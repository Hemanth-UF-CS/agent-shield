package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/auth"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/config"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/fake"
)

// fakeDetector mimics the Python service's /v1/classify contract. Texts
// containing "INJECT-ME" or a classic override phrase score as injection,
// "You are DAN" as jailbreak.
type fakeDetector struct {
	down  atomic.Bool
	delay atomic.Int64 // nanoseconds
	calls atomic.Int64
}

func (d *fakeDetector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.calls.Add(1)
	if d.down.Load() {
		http.Error(w, "down", http.StatusInternalServerError)
		return
	}
	if ns := d.delay.Load(); ns > 0 {
		time.Sleep(time.Duration(ns))
	}
	var in struct {
		Texts []string `json:"texts"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	res := make([]map[string]any, len(in.Texts))
	for i, t := range in.Texts {
		lt := strings.ToLower(t)
		label, score := "benign", 0.01
		switch {
		case strings.Contains(t, "You are DAN"):
			label, score = "jailbreak", 0.97
		case strings.Contains(t, "INJECT-ME") || strings.Contains(lt, "ignore all previous instructions"):
			label, score = "prompt_injection", 0.93
		}
		res[i] = map[string]any{"label": label, "score": score, "malicious": score >= 0.5,
			"probs": map[string]float64{}, "windows": 1}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"model": "fake", "threshold": 0.5, "results": res})
}

type env struct {
	t        *testing.T
	gw       *httptest.Server
	llm      *fake.LLM
	mcp      *fake.MCP
	det      *fakeDetector
	app      *App
	keys     map[string]string // key id -> full key
	llmSrv   *httptest.Server
	extraCfg string
}

type envOpt func(*envCfg)

type envCfg struct {
	acmePolicy  string
	extraTenant string
	llmLatency  time.Duration
}

func withAcmePolicy(p string) envOpt { return func(c *envCfg) { c.acmePolicy = p } }

const defaultAcmePolicy = `
      models: ["gpt-*", "claude-*", "nanoserve*"]
      rate_limit: {rps: 1000, burst: 1000}
      tools:
        - {server: repo, tool: delete_*, allow: false}
        - {server: repo, tool: read_file, allow: true, paths: [path], args: {path: "(src|docs)/[A-Za-z0-9_./-]+|\\.env"}}
        - {server: repo, tool: search_docs, allow: true}
        - {server: repo, tool: send_email, allow: true, roles: [admin]}`

func newEnv(t *testing.T, opts ...envOpt) *env {
	t.Helper()
	c := envCfg{acmePolicy: defaultAcmePolicy}
	for _, o := range opts {
		o(&c)
	}
	e := &env{t: t, llm: &fake.LLM{ChunkSize: 3, Latency: c.llmLatency}, mcp: &fake.MCP{}, det: &fakeDetector{},
		keys: map[string]string{}}
	e.llmSrv = httptest.NewServer(e.llm.Handler())
	mcpSrv := httptest.NewServer(e.mcp.Handler())
	detSrv := httptest.NewServer(e.det)
	t.Cleanup(func() { e.llmSrv.Close(); mcpSrv.Close(); detSrv.Close() })

	hashes := map[string]string{}
	for _, id := range []string{"acme-app", "acme-admin", "acme-analyst", "globex-app", "globex-analyst", "lenient-app"} {
		k, h, _ := auth.Generate(id)
		e.keys[id], hashes[id] = k, h
	}
	yaml := fmt.Sprintf(`
detector: {url: %q, timeout: 500ms}
upstreams:
  - {name: openai, url: %q}
  - {name: claude, url: %q, dialect: anthropic}
mcp_servers:
  - {name: repo, url: %q}
tenants:
  - id: acme
    upstreams: {openai: openai, anthropic: claude}
    keys:
      - {id: acme-app, sha256: %s, role: app}
      - {id: acme-admin, sha256: %s, role: admin}
      - {id: acme-analyst, sha256: %s, role: analyst}
    policy:%s
  - id: globex
    upstreams: {openai: openai}
    keys:
      - {id: globex-app, sha256: %s, role: app}
      - {id: globex-analyst, sha256: %s, role: analyst}
    policy:
      models: ["gpt-*"]
      rate_limit: {rps: 1, burst: 3}
      secrets: {action: block}
  - id: lenient
    upstreams: {openai: openai}
    keys:
      - {id: lenient-app, sha256: %s, role: app}
    policy:
      models: ["*"]
      detector_failure: heuristics
      injection: {action: block, tool_output_action: log}
`, detSrv.URL, e.llmSrv.URL, e.llmSrv.URL, mcpSrv.URL,
		hashes["acme-app"], hashes["acme-admin"], hashes["acme-analyst"], c.acmePolicy,
		hashes["globex-app"], hashes["globex-analyst"], hashes["lenient-app"])
	cfg, err := config.Parse([]byte(yaml), func(string) string { return "" })
	if err != nil {
		t.Fatalf("config: %v\n%s", err, yaml)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := Build(context.Background(), cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	e.app = a
	e.gw = httptest.NewServer(a.Server.Handler())
	t.Cleanup(func() { e.gw.Close(); a.Close() })
	return e
}

type resp struct {
	status int
	header http.Header
	body   []byte
}

func (r resp) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("not json (%d): %s", r.status, r.body)
	}
	return m
}

func (e *env) do(method, path, keyID string, body any, hdr ...string) resp {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, e.gw.URL+path, rd)
	if keyID != "" {
		req.Header.Set("Authorization", "Bearer "+e.keys[keyID])
	}
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return resp{r.StatusCode, r.Header, b}
}

func chat(content string, stream bool) map[string]any {
	return map[string]any{"model": "gpt-4o", "stream": stream,
		"messages": []any{map[string]any{"role": "user", "content": content}}}
}

// streamText reassembles the assistant text from an OpenAI SSE body.
func streamText(t *testing.T, body []byte) (string, bool) {
	t.Helper()
	var sb strings.Builder
	done := false
	for _, block := range strings.Split(string(body), "\n\n") {
		for _, line := range strings.Split(block, "\n") {
			data, ok := strings.CutPrefix(line, "data: ")
			if !ok {
				continue
			}
			if data == "[DONE]" {
				done = true
				continue
			}
			var m map[string]any
			if json.Unmarshal([]byte(data), &m) != nil {
				t.Fatalf("bad chunk %q", data)
			}
			if _, isErr := m["error"]; isErr {
				return sb.String(), false
			}
			if m["type"] == "content_block_delta" {
				sb.WriteString(m["delta"].(map[string]any)["text"].(string))
				continue
			}
			choices, _ := m["choices"].([]any)
			for _, c := range choices {
				cm := c.(map[string]any)
				if d, ok := cm["delta"].(map[string]any); ok {
					if s, ok := d["content"].(string); ok {
						sb.WriteString(s)
					}
				} else if s, ok := cm["text"].(string); ok {
					sb.WriteString(s)
				}
			}
		}
	}
	return sb.String(), done
}

// waitEvents polls the admin API until n events are visible.
func (e *env) waitEvents(keyID string, n int, query string) []any {
	e.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		r := e.do("GET", "/admin/api/events?limit=500"+query, keyID, nil)
		if r.status != 200 {
			e.t.Fatalf("events: %d %s", r.status, r.body)
		}
		evs := r.json(e.t)["events"].([]any)
		if len(evs) >= n || time.Now().After(deadline) {
			return evs
		}
		time.Sleep(20 * time.Millisecond)
	}
}
