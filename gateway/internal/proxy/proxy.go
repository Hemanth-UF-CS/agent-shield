// Package proxy implements the inspecting reverse proxy for LLM APIs.
//
// Request path: auth and rate limiting (server package) -> parse -> policy
// checks -> inspection -> redaction -> upstream -> response inspection
// (buffered or streaming) -> audit.
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/audit"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/auth"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/breaker"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/inspect"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/metrics"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/policy"
)

type Upstream struct {
	Name    string
	BaseURL string
	Dialect string
	APIKey  string
	Breaker *breaker.Breaker
	Client  *http.Client
}

func NewUpstream(name, baseURL, dialect, apiKey string, timeout time.Duration, br *breaker.Breaker) *Upstream {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   512,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		ForceAttemptHTTP2:     true,
	}
	return &Upstream{Name: name, BaseURL: strings.TrimRight(baseURL, "/"), Dialect: dialect, APIKey: apiKey,
		Breaker: br, Client: &http.Client{Transport: tr}}
}

type Tenant struct {
	ID        string
	Policy    *policy.Policy
	Upstreams map[string]*Upstream // by dialect
}

type Inspector interface {
	Inspect(ctx context.Context, tenant string, p *policy.Policy, segs []inspect.Segment) *inspect.Verdict
	ScannerFor(p *policy.Policy) *inspect.SecretScanner
}

type Handler struct {
	Tenants map[string]*Tenant
	Engine  Inspector
	Audit   *audit.Logger
	Metrics *metrics.M
	MaxBody int64
	Log     *slog.Logger
}

var dialects = map[string]dialect{"openai": openAI{}, "anthropic": anthropic{}}

// forwarded request headers; everything else (cookies, the client's gateway
// key, hop-by-hop headers) is dropped.
var forwardReq = []string{"Content-Type", "Accept", "Anthropic-Version", "Anthropic-Beta", "Openai-Beta", "User-Agent"}
var forwardResp = []string{"Content-Type", "Request-Id", "X-Request-Id", "Anthropic-Ratelimit-Requests-Remaining",
	"Openai-Processing-Ms", "Retry-After"}

// LLM returns the handler for one route. upstreamPath is appended to the
// upstream base URL (e.g. "/v1/chat/completions").
func (h *Handler) LLM(dialectName, route, upstreamPath string) http.HandlerFunc {
	d := dialects[dialectName]
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		pr, _ := auth.PrincipalFrom(r.Context())
		ev := audit.Event{Tenant: pr.Tenant, KeyID: pr.KeyID, Route: route, Direction: "request",
			ClientIP: clientIP(r)}
		finish := func(status int, action policy.Action, reason string) {
			ev.Status, ev.Action, ev.Reason = status, string(action), reason
			h.Metrics.Requests.WithLabelValues(pr.Tenant, route, ev.Action).Inc()
			for _, f := range ev.Findings {
				h.Metrics.Findings.WithLabelValues(pr.Tenant, string(f.Kind), f.Rule).Inc()
			}
			h.Audit.Log(ev)
		}
		fail := func(status int, action policy.Action, code, msg string) {
			writeJSON(w, status, d.errorBody(status, code, msg))
			finish(status, action, code)
		}

		if !pr.Can(auth.PermInvokeLLM) {
			fail(http.StatusForbidden, policy.ActionBlock, "forbidden", "key role may not call models")
			return
		}
		t := h.Tenants[pr.Tenant]
		up := t.Upstreams[dialectName]
		if up == nil {
			fail(http.StatusNotFound, policy.ActionBlock, "no_upstream", "no "+dialectName+" upstream configured for tenant")
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.MaxBody))
		if err != nil {
			fail(http.StatusRequestEntityTooLarge, policy.ActionBlock, "body_too_large", "request body too large")
			return
		}
		ev.RequestBytes = len(raw)
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			fail(http.StatusBadRequest, policy.ActionBlock, "bad_json", "request body is not a JSON object")
			return
		}
		p, err := d.parse(body)
		if err != nil {
			fail(http.StatusBadRequest, policy.ActionBlock, "bad_request", err.Error())
			return
		}
		ev.Model = p.Model
		if !t.Policy.ModelAllowed(p.Model) {
			fail(http.StatusForbidden, policy.ActionBlock, "model_not_allowed", fmt.Sprintf("model %q is not allowed for this tenant", p.Model))
			return
		}
		total := 0
		for _, s := range p.Segments {
			total += len(s.Text)
		}
		if total > t.Policy.MaxPromptChars {
			fail(http.StatusRequestEntityTooLarge, policy.ActionBlock, "prompt_too_large", "prompt exceeds tenant limit")
			return
		}

		v := h.Engine.Inspect(r.Context(), pr.Tenant, t.Policy, p.Segments)
		ev.InspectMS = msSince(start)
		ev.DetectorMS = v.DetectorMS
		ev.Findings = v.Findings
		h.Metrics.InspectSeconds.WithLabelValues(route, "request").Observe(ev.InspectMS / 1000)
		if v.DetectorMS > 0 {
			h.Metrics.DetectorSecs.Observe(v.DetectorMS / 1000)
		}
		if v.DetectorErr != nil {
			h.Metrics.DetectorErrors.Inc()
		}
		h.Metrics.CacheHits.Add(float64(v.CacheHits))
		if v.Blocked() {
			fail(http.StatusForbidden, policy.ActionBlock, blockCode(v), blockMessage(v))
			return
		}
		action := v.Action
		if len(v.Redacted) > 0 {
			p.applyRedactions(v.Redacted)
			raw, _ = json.Marshal(body)
		}

		resp, upMS, err := h.forward(r, up, upstreamPath, raw)
		ev.UpstreamMS = upMS
		if err != nil {
			status := http.StatusBadGateway
			code := "upstream_error"
			if errors.Is(err, breaker.ErrOpen) {
				status, code = http.StatusServiceUnavailable, "upstream_unavailable"
			}
			h.Log.Warn("upstream", "tenant", pr.Tenant, "upstream", up.Name, "err", err)
			writeJSON(w, status, d.errorBody(status, code, "upstream request failed"))
			finish(status, action, code)
			return
		}
		defer func() { _ = resp.Body.Close() }()

		copyHeaders(w.Header(), resp.Header, forwardResp)
		inspectOut := t.Policy.InspectsResponses() && resp.StatusCode == http.StatusOK
		ct := resp.Header.Get("Content-Type")
		switch {
		case inspectOut && strings.HasPrefix(ct, "text/event-stream"):
			g := newStreamGuard(h.Engine.ScannerFor(t.Policy), t.Policy)
			w.Header().Del("Content-Length")
			w.WriteHeader(resp.StatusCode)
			err := h.relayStream(w, resp.Body, d, g)
			ev.Findings = append(ev.Findings, g.Findings...)
			if g.Blocked {
				h.Metrics.StreamAborts.WithLabelValues(pr.Tenant, "secret").Inc()
				action = policy.ActionBlock
			} else if len(g.Findings) > 0 {
				action = policy.Stricter(action, actionFor(t.Policy, g.Findings))
			}
			if err != nil && !g.Blocked {
				h.Log.Info("stream ended early", "tenant", pr.Tenant, "err", err)
			}
			finish(resp.StatusCode, action, "")
		case inspectOut && strings.HasPrefix(ct, "application/json"):
			out, findings, blocked, err := h.inspectBody(resp.Body, d, t.Policy)
			ev.Findings = append(ev.Findings, findings...)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, d.errorBody(502, "bad_upstream_response", "could not read upstream response"))
				finish(http.StatusBadGateway, action, "bad_upstream_response")
				return
			}
			if blocked {
				writeJSON(w, http.StatusForbidden, d.errorBody(403, "response_blocked", "model response contained data this tenant blocks"))
				finish(http.StatusForbidden, policy.ActionBlock, "response_blocked")
				return
			}
			if len(findings) > 0 {
				action = policy.Stricter(action, actionFor(t.Policy, findings))
			}
			w.Header().Del("Content-Length")
			writeJSON(w, resp.StatusCode, out)
			finish(resp.StatusCode, action, "")
		default:
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, io.LimitReader(resp.Body, 64<<20))
			finish(resp.StatusCode, action, "")
		}
	}
}

func (h *Handler) forward(r *http.Request, up *Upstream, path string, body []byte) (*http.Response, float64, error) {
	if err := up.Breaker.Allow(); err != nil {
		return nil, 0, err
	}
	t0 := time.Now()
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, up.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		up.Breaker.Record(false)
		return nil, 0, err
	}
	copyHeaders(req.Header, r.Header, forwardReq)
	req.Header.Set("Content-Type", "application/json")
	if up.APIKey != "" {
		if up.Dialect == "anthropic" {
			req.Header.Set("X-Api-Key", up.APIKey)
		} else {
			req.Header.Set("Authorization", "Bearer "+up.APIKey)
		}
	}
	resp, err := up.Client.Do(req)
	ms := msSince(t0)
	class := "error"
	if err == nil {
		class = fmt.Sprintf("%dxx", resp.StatusCode/100)
	}
	h.Metrics.UpstreamSecs.WithLabelValues(up.Name, class).Observe(ms / 1000)
	// 5xx and transport failures count against the breaker; 4xx are the
	// caller's problem and say nothing about upstream health. A client that
	// cancels its own request says nothing either.
	if r.Context().Err() == nil {
		up.Breaker.Record(err == nil && resp.StatusCode < 500)
	}
	return resp, ms, err
}

func (h *Handler) inspectBody(r io.Reader, d dialect, p *policy.Policy) ([]byte, []inspect.Finding, bool, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 32<<20))
	if err != nil {
		return nil, nil, false, err
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, nil, false, err
	}
	sc := h.Engine.ScannerFor(p)
	var all []inspect.Finding
	changed := false
	for _, ref := range d.responseTexts(body) {
		fs := sc.Scan(ref.get())
		var red []inspect.Finding
		for _, f := range fs {
			f.Source = inspect.SourceResponse
			all = append(all, f)
			act := p.Secrets.Action
			if f.Kind == inspect.KindPII {
				act = p.Secrets.PIIAction
			}
			switch act {
			case policy.ActionBlock:
				return nil, all, true, nil
			case policy.ActionRedact:
				red = append(red, f)
			}
		}
		if len(red) > 0 {
			ref.set(inspect.Redact(ref.get(), red))
			changed = true
		}
	}
	if !changed {
		return raw, all, false, nil
	}
	out, err := json.Marshal(body)
	return out, all, false, err
}

// relayStream forwards SSE events, routing text deltas through the guard.
func (h *Handler) relayStream(w http.ResponseWriter, upstream io.Reader, d dialect, g *streamGuard) error {
	fl, _ := w.(http.Flusher)
	rd := newSSEReader(upstream)
	templates := map[string]map[string]any{}
	send := func(ev sseEvent) error {
		if err := writeSSE(w, ev); err != nil {
			return err
		}
		if fl != nil {
			fl.Flush()
		}
		return nil
	}
	flushKey := func(key string) error {
		rest := g.flush(key)
		if rest == "" || g.Blocked {
			return nil
		}
		return send(synthDelta(d, templates[key], key, rest))
	}
	for {
		ev, err := rd.Next()
		if errors.Is(err, io.EOF) {
			for _, k := range g.keys() {
				if err := flushKey(k); err != nil {
					return err
				}
			}
			return nil
		}
		if err != nil {
			return err
		}
		if bytes.Equal(bytes.TrimSpace(ev.Data), []byte("[DONE]")) {
			for _, k := range g.keys() {
				if err := flushKey(k); err != nil {
					return err
				}
			}
			if g.Blocked {
				return nil
			}
			if err := send(ev); err != nil {
				return err
			}
			continue
		}
		var body map[string]any
		if json.Unmarshal(ev.Data, &body) != nil {
			if err := send(ev); err != nil {
				return err
			}
			continue
		}
		key, text, isDelta := d.streamDelta(ev, body)
		endKey, ended := d.streamEnd(ev, body)
		if isDelta {
			templates[key] = body
			out := g.push(key, text)
			if ended && endKey == key {
				out += g.flush(key)
				ended = false
			}
			if g.Blocked {
				return send(blockEvent(d))
			}
			d.setStreamDelta(body, out)
			ev.Data, _ = json.Marshal(body)
		}
		if ended {
			if err := flushKey(endKey); err != nil {
				return err
			}
			if g.Blocked {
				return send(blockEvent(d))
			}
		}
		if err := send(ev); err != nil {
			return err
		}
	}
}

// synthDelta builds an extra delta event carrying held-back text. It reuses
// the last delta seen on that channel so ids and model names stay consistent.
func synthDelta(d dialect, tmpl map[string]any, key, text string) sseEvent {
	if d.name() == "anthropic" {
		b, _ := json.Marshal(map[string]any{"type": "content_block_delta", "index": json.Number(key),
			"delta": map[string]any{"type": "text_delta", "text": text}})
		return sseEvent{Event: "content_block_delta", Data: b}
	}
	var body map[string]any
	if tmpl != nil {
		b, _ := json.Marshal(tmpl)
		_ = json.Unmarshal(b, &body)
	} else {
		body = map[string]any{"object": "chat.completion.chunk", "choices": []any{map[string]any{"index": 0, "delta": map[string]any{}}}}
	}
	if cm, _ := firstChoice(body); cm != nil {
		cm["finish_reason"] = nil
	}
	d.setStreamDelta(body, text)
	b, _ := json.Marshal(body)
	return sseEvent{Data: b}
}

func blockEvent(d dialect) sseEvent {
	msg := "response stopped: model output contained data this tenant blocks"
	if d.name() == "anthropic" {
		return sseEvent{Event: "error", Data: d.errorBody(403, "response_blocked", msg)}
	}
	return sseEvent{Data: d.errorBody(403, "response_blocked", msg)}
}

func actionFor(p *policy.Policy, fs []inspect.Finding) policy.Action {
	a := policy.ActionAllow
	for _, f := range fs {
		switch f.Kind {
		case inspect.KindPII:
			a = policy.Stricter(a, p.Secrets.PIIAction)
		case inspect.KindSecret:
			a = policy.Stricter(a, p.Secrets.Action)
		}
	}
	return a
}

func blockCode(v *inspect.Verdict) string {
	worst := ""
	for _, f := range v.Findings {
		switch f.Kind {
		case inspect.KindDetector:
			if worst == "" {
				worst = "detector_unavailable"
			}
		case inspect.KindSecret, inspect.KindPII:
			if worst == "" || worst == "detector_unavailable" {
				worst = "sensitive_data"
			}
		case inspect.KindInjection, inspect.KindJailbreak:
			worst = string(f.Kind)
		}
	}
	if worst == "" {
		worst = "policy"
	}
	return worst
}

func blockMessage(v *inspect.Verdict) string {
	switch blockCode(v) {
	case "prompt_injection":
		return "request blocked: prompt injection detected"
	case "jailbreak":
		return "request blocked: jailbreak attempt detected"
	case "sensitive_data":
		return "request blocked: contains credentials or personal data"
	case "detector_unavailable":
		return "request blocked: security inspection unavailable (fail-closed)"
	}
	return "request blocked by policy"
}

func copyHeaders(dst, src http.Header, names []string) {
	for _, n := range names {
		if v := src.Values(n); len(v) > 0 {
			dst[http.CanonicalHeaderKey(n)] = append([]string(nil), v...)
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func msSince(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
