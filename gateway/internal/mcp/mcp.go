// Package mcp is a security proxy for Model Context Protocol servers using
// the Streamable HTTP transport (JSON-RPC 2.0 over POST, optional SSE).
//
// What it enforces:
//   - tools/call: tenant tool rules (default deny), role checks, argument
//     constraints, and secret scanning of arguments (exfiltration).
//   - tools/list: tools the caller may not call are removed from the
//     listing, so the model never learns they exist.
//   - tools/call results: text content is run through the injection
//     detector as untrusted tool output, and secrets are redacted.
//   - sessions: upstream Mcp-Session-Id values are wrapped in an HMAC bound
//     to the tenant. A session id leaked from one tenant is useless to
//     another, and replicas need no shared session table.
//
// JSON-RPC batches are rejected. The 2025-06-18 MCP revision removed
// batching, and supporting it would mean partially forwarding a batch.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/audit"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/auth"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/inspect"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/metrics"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/policy"
)

const (
	codeDenied       = -32001
	codeInvalid      = -32600
	codeUpstream     = -32002
	sessionHeader    = "Mcp-Session-Id"
	protocolHeader   = "Mcp-Protocol-Version"
	withheldToolText = "[AgentShield] tool output withheld: it contained instructions aimed at the AI model (possible prompt injection)."
)

type Server struct {
	Name   string
	URL    string
	Client *http.Client
}

func NewServer(name, url string, timeout time.Duration) *Server {
	tr := &http.Transport{DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		MaxIdleConnsPerHost: 128, IdleConnTimeout: 90 * time.Second, ResponseHeaderTimeout: timeout}
	return &Server{Name: name, URL: url, Client: &http.Client{Transport: tr}}
}

type Inspector interface {
	Inspect(ctx context.Context, tenant string, p *policy.Policy, segs []inspect.Segment) *inspect.Verdict
	ScannerFor(p *policy.Policy) *inspect.SecretScanner
}

type Proxy struct {
	Servers   map[string]*Server
	Policies  func(tenant string) *policy.Policy
	Engine    Inspector
	Audit     *audit.Logger
	Metrics   *metrics.M
	MaxBody   int64
	SessionKy []byte
	Log       *slog.Logger
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type callParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// ServeHTTP handles /mcp/{server}.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	pr, _ := auth.PrincipalFrom(r.Context())
	srv := p.Servers[r.PathValue("server")]
	if srv == nil {
		http.Error(w, "unknown MCP server", http.StatusNotFound)
		return
	}
	if !pr.Can(auth.PermInvokeTools) {
		http.Error(w, "key role may not call tools", http.StatusForbidden)
		return
	}
	pol := p.Policies(pr.Tenant)

	upstreamSID := ""
	if sid := r.Header.Get(sessionHeader); sid != "" {
		var ok bool
		upstreamSID, ok = p.unwrapSession(pr.Tenant, srv.Name, sid)
		if !ok {
			// Unknown or foreign session: 404 tells a compliant client to
			// start a new session rather than retry.
			http.Error(w, "unknown session", http.StatusNotFound)
			p.audit(pr, srv.Name, "", "block", "foreign_session", nil, 0, http.StatusNotFound)
			return
		}
	}

	switch r.Method {
	case http.MethodGet, http.MethodDelete:
		p.passthrough(w, r, srv, pr, pol, upstreamSID, nil)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, p.MaxBody))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		writeRPC(w, rpcMessage{JSONRPC: "2.0", ID: json.RawMessage("null"),
			Error: &rpcError{codeInvalid, "JSON-RPC batches are not supported"}})
		return
	}
	var msg rpcMessage
	if err := json.Unmarshal(raw, &msg); err != nil || msg.JSONRPC != "2.0" {
		writeRPC(w, rpcMessage{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
		return
	}

	var call *callParams
	if msg.Method == "tools/call" {
		start := time.Now()
		call = &callParams{}
		if err := json.Unmarshal(msg.Params, call); err != nil || call.Name == "" {
			writeRPC(w, rpcMessage{JSONRPC: "2.0", ID: msg.ID, Error: &rpcError{-32602, "invalid tools/call params"}})
			return
		}
		d := pol.AuthorizeTool(srv.Name, call.Name, string(pr.Role), call.Arguments)
		if !d.Allowed {
			p.Metrics.ToolDecisions.WithLabelValues(pr.Tenant, srv.Name, call.Name, "deny").Inc()
			writeRPC(w, rpcMessage{JSONRPC: "2.0", ID: msg.ID,
				Error: &rpcError{codeDenied, "AgentShield: tool call denied: " + d.Reason}})
			p.audit(pr, srv.Name, call.Name, "block", d.Reason, nil, msSince(start), http.StatusOK)
			return
		}
		// Arguments are written by the model, so a successful injection
		// shows up here as data being smuggled out through a tool.
		findings, blocked, newArgs := p.scanArgs(pol, call.Arguments)
		if blocked {
			p.Metrics.ToolDecisions.WithLabelValues(pr.Tenant, srv.Name, call.Name, "deny").Inc()
			writeRPC(w, rpcMessage{JSONRPC: "2.0", ID: msg.ID,
				Error: &rpcError{codeDenied, "AgentShield: tool arguments contain credentials or personal data"}})
			p.audit(pr, srv.Name, call.Name, "block", "sensitive_arguments", findings, msSince(start), http.StatusOK)
			return
		}
		if newArgs != nil {
			var params map[string]any
			_ = json.Unmarshal(msg.Params, &params)
			params["arguments"] = newArgs
			msg.Params, _ = json.Marshal(params)
			raw, _ = json.Marshal(msg)
		}
		p.Metrics.ToolDecisions.WithLabelValues(pr.Tenant, srv.Name, call.Name, "allow").Inc()
	}
	p.passthrough(w, r, srv, pr, pol, upstreamSID, &exchange{req: msg, body: raw, call: call})
}

type exchange struct {
	req  rpcMessage
	body []byte
	call *callParams
}

func (p *Proxy) passthrough(w http.ResponseWriter, r *http.Request, srv *Server, pr auth.Principal, pol *policy.Policy,
	upstreamSID string, ex *exchange) {
	start := time.Now()
	var body io.Reader
	if ex != nil {
		body = bytes.NewReader(ex.body)
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, srv.URL, body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	for _, h := range []string{"Accept", "Content-Type", protocolHeader, "Last-Event-Id"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	if upstreamSID != "" {
		req.Header.Set(sessionHeader, upstreamSID)
	}
	resp, err := srv.Client.Do(req) //nolint:gosec // URL comes from operator config, not the request
	if err != nil {
		if ex != nil && ex.req.ID != nil {
			writeRPC(w, rpcMessage{JSONRPC: "2.0", ID: ex.req.ID, Error: &rpcError{codeUpstream, "upstream MCP server unavailable"}})
		} else {
			http.Error(w, "upstream MCP server unavailable", http.StatusBadGateway)
		}
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if sid := resp.Header.Get(sessionHeader); sid != "" {
		w.Header().Set(sessionHeader, p.wrapSession(pr.Tenant, srv.Name, sid))
	}
	if v := resp.Header.Get(protocolHeader); v != "" {
		w.Header().Set(protocolHeader, v)
	}
	ct := resp.Header.Get("Content-Type")
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}

	var findings []inspect.Finding
	action := "allow"
	transform := func(m []byte) []byte {
		out, fs, act := p.filterMessage(r.Context(), pr, pol, srv.Name, ex, m)
		findings = append(findings, fs...)
		if act != "" {
			action = act
		}
		return out
	}

	switch {
	case strings.HasPrefix(ct, "application/json"):
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		if err != nil {
			http.Error(w, "upstream read failed", http.StatusBadGateway)
			return
		}
		out := transform(raw)
		w.Header().Del("Content-Length")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(out)
	case strings.HasPrefix(ct, "text/event-stream"):
		w.WriteHeader(resp.StatusCode)
		p.relaySSE(w, resp.Body, transform)
	default:
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 32<<20))
	}
	if ex != nil && ex.req.Method != "" {
		tool := ""
		if ex.call != nil {
			tool = ex.call.Name
		}
		if ex.req.Method == "tools/call" || len(findings) > 0 {
			p.audit(pr, srv.Name, tool, action, ex.req.Method, findings, msSince(start), resp.StatusCode)
		}
	}
}

// filterMessage applies response-side policy to one JSON-RPC message from
// the server. It returns the (possibly rewritten) message.
func (p *Proxy) filterMessage(ctx context.Context, pr auth.Principal, pol *policy.Policy, server string,
	ex *exchange, raw []byte) ([]byte, []inspect.Finding, string) {
	if ex == nil || ex.req.ID == nil {
		return raw, nil, ""
	}
	var m rpcMessage
	if json.Unmarshal(raw, &m) != nil || m.Result == nil || !bytes.Equal(bytes.TrimSpace(m.ID), bytes.TrimSpace(ex.req.ID)) {
		return raw, nil, ""
	}
	switch ex.req.Method {
	case "tools/list":
		var res map[string]any
		if json.Unmarshal(m.Result, &res) != nil {
			return raw, nil, ""
		}
		tools, _ := res["tools"].([]any)
		kept := make([]any, 0, len(tools))
		for _, t := range tools {
			tm, _ := t.(map[string]any)
			name, _ := tm["name"].(string)
			if visible(pol, server, name, string(pr.Role)) {
				kept = append(kept, t)
			}
		}
		res["tools"] = kept
		m.Result, _ = json.Marshal(res)
		out, _ := json.Marshal(m)
		return out, nil, ""
	case "tools/call":
		var res map[string]any
		if json.Unmarshal(m.Result, &res) != nil {
			return raw, nil, ""
		}
		content, _ := res["content"].([]any)
		var segs []inspect.Segment
		var refs []map[string]any
		for _, c := range content {
			cm, _ := c.(map[string]any)
			if cm["type"] == "text" {
				if s, _ := cm["text"].(string); s != "" {
					segs = append(segs, inspect.Segment{Index: len(refs), Source: inspect.SourceTool, Text: s})
					refs = append(refs, cm)
				}
			}
		}
		if len(segs) == 0 {
			return raw, nil, ""
		}
		v := p.Engine.Inspect(ctx, pr.Tenant, pol, segs)
		if v.DetectorErr != nil {
			p.Metrics.DetectorErrors.Inc()
		}
		if v.Blocked() {
			res = map[string]any{"content": []any{map[string]any{"type": "text", "text": withheldToolText}}, "isError": true}
			m.Result, _ = json.Marshal(res)
			out, _ := json.Marshal(m)
			return out, v.Findings, "block"
		}
		act := ""
		if len(v.Redacted) > 0 {
			for i, t := range v.Redacted {
				refs[i]["text"] = t
			}
			m.Result, _ = json.Marshal(res)
			raw, _ = json.Marshal(m)
			act = "redact"
		} else if len(v.Findings) > 0 {
			act = "log"
		}
		return raw, v.Findings, act
	}
	return raw, nil, ""
}

// visible reports whether a tool should appear in tools/list: its first
// matching rule allows it for this role. Argument constraints are checked at
// call time.
func visible(pol *policy.Policy, server, tool, role string) bool {
	for _, r := range pol.Tools {
		if r.Server != "*" && r.Server != server {
			continue
		}
		if ok, _ := pathMatch(r.Tool, tool); !ok {
			continue
		}
		if !r.Allow {
			return false
		}
		if len(r.Roles) == 0 {
			return true
		}
		for _, x := range r.Roles {
			if x == role {
				return true
			}
		}
		return false
	}
	return false
}

func (p *Proxy) scanArgs(pol *policy.Policy, args map[string]any) ([]inspect.Finding, bool, map[string]any) {
	sc := p.Engine.ScannerFor(pol)
	var all []inspect.Finding
	changed := false
	var walk func(v any, depth int) (any, bool)
	walk = func(v any, depth int) (any, bool) {
		if depth > 16 {
			return v, false
		}
		switch t := v.(type) {
		case string:
			fs := sc.Scan(t)
			var red []inspect.Finding
			for _, f := range fs {
				all = append(all, f)
				act := pol.Secrets.Action
				if f.Kind == inspect.KindPII {
					act = pol.Secrets.PIIAction
				}
				if act == policy.ActionBlock {
					return v, true
				}
				if act == policy.ActionRedact {
					red = append(red, f)
				}
			}
			if len(red) > 0 {
				changed = true
				return inspect.Redact(t, red), false
			}
			return t, false
		case map[string]any:
			for k, x := range t {
				nv, b := walk(x, depth+1)
				if b {
					return v, true
				}
				t[k] = nv
			}
		case []any:
			for i, x := range t {
				nv, b := walk(x, depth+1)
				if b {
					return v, true
				}
				t[i] = nv
			}
		}
		return v, false
	}
	if args == nil {
		return nil, false, nil
	}
	if _, blocked := walk(args, 0); blocked {
		return all, true, nil
	}
	if changed {
		return all, false, args
	}
	return all, false, nil
}

func (p *Proxy) relaySSE(w http.ResponseWriter, body io.Reader, transform func([]byte) []byte) {
	fl, _ := w.(http.Flusher)
	rd := bufioReader(body)
	var data [][]byte
	var event string
	emit := func() {
		if len(data) == 0 && event == "" {
			return
		}
		payload := transform(bytes.Join(data, []byte("\n")))
		var b bytes.Buffer
		if event != "" {
			b.WriteString("event: " + event + "\n")
		}
		b.WriteString("data: ")
		b.Write(payload)
		b.WriteString("\n\n")
		_, _ = w.Write(b.Bytes())
		if fl != nil {
			fl.Flush()
		}
		data, event = nil, ""
	}
	for {
		line, err := rd.ReadBytes('\n')
		line = bytes.TrimRight(line, "\r\n")
		switch {
		case len(line) == 0 && err == nil:
			emit()
		case bytes.HasPrefix(line, []byte("data:")):
			data = append(data, bytes.TrimPrefix(bytes.TrimPrefix(line, []byte("data:")), []byte(" ")))
		case bytes.HasPrefix(line, []byte("event:")):
			event = string(bytes.TrimSpace(line[6:]))
		case bytes.HasPrefix(line, []byte("id:")):
			// pass ids through so resumption works
			_, _ = w.Write(append(line, '\n'))
		}
		if err != nil {
			emit()
			return
		}
	}
}

// ---- sessions ---------------------------------------------------------------

func (p *Proxy) sessionMAC(tenant, server, sid string) []byte {
	m := hmac.New(sha256.New, p.SessionKy)
	m.Write([]byte(tenant + "\x00" + server + "\x00" + sid))
	return m.Sum(nil)[:16]
}

func (p *Proxy) wrapSession(tenant, server, sid string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(sid)) + "." +
		base64.RawURLEncoding.EncodeToString(p.sessionMAC(tenant, server, sid))
}

func (p *Proxy) unwrapSession(tenant, server, token string) (string, bool) {
	a, b, ok := strings.Cut(token, ".")
	if !ok {
		return "", false
	}
	sid, err1 := base64.RawURLEncoding.DecodeString(a)
	mac, err2 := base64.RawURLEncoding.DecodeString(b)
	if err1 != nil || err2 != nil {
		return "", false
	}
	if !hmac.Equal(mac, p.sessionMAC(tenant, server, string(sid))) {
		return "", false
	}
	return string(sid), true
}

func (p *Proxy) audit(pr auth.Principal, server, tool, action, reason string, fs []inspect.Finding, ms float64, status int) {
	p.Metrics.Requests.WithLabelValues(pr.Tenant, "mcp", action).Inc()
	for _, f := range fs {
		p.Metrics.Findings.WithLabelValues(pr.Tenant, string(f.Kind), f.Rule).Inc()
	}
	t := server
	if tool != "" {
		t = server + "/" + tool
	}
	p.Audit.Log(audit.Event{Tenant: pr.Tenant, KeyID: pr.KeyID, Route: "mcp", Direction: "tool", Tool: t,
		Action: action, Reason: reason, Findings: fs, InspectMS: ms, Status: status})
}

func writeRPC(w http.ResponseWriter, m rpcMessage) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(m)
}

func msSince(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }

func bufioReader(r io.Reader) *bufio.Reader { return bufio.NewReaderSize(r, 64<<10) }

func pathMatch(pattern, name string) (bool, error) { return path.Match(pattern, name) }
