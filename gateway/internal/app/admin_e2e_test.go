package app

import (
	"bufio"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestEventsAreTenantScoped(t *testing.T) {
	e := newEnv(t)
	e.do("POST", "/v1/chat/completions", "acme-app", chat("INJECT-ME acme", false))
	e.do("POST", "/v1/chat/completions", "acme-app", chat("hello acme", false))
	e.do("POST", "/v1/chat/completions", "globex-app", chat("hello globex", false))

	acme := e.waitEvents("acme-analyst", 2, "")
	globex := e.waitEvents("globex-analyst", 1, "")
	if len(acme) != 2 || len(globex) != 1 {
		t.Fatalf("acme %d globex %d", len(acme), len(globex))
	}
	for _, x := range acme {
		if x.(map[string]any)["tenant"] != "acme" {
			t.Fatal("cross-tenant event visible")
		}
	}
	// a tenant query parameter must not widen scope
	r := e.do("GET", "/admin/api/events?tenant=acme", "globex-analyst", nil)
	for _, x := range r.json(t)["events"].([]any) {
		if x.(map[string]any)["tenant"] != "globex" {
			t.Fatal("tenant parameter honoured")
		}
	}
}

func TestEventsRecordFindingsAndLatency(t *testing.T) {
	e := newEnv(t)
	e.do("POST", "/v1/chat/completions", "acme-app", chat("INJECT-ME", false))
	evs := e.waitEvents("acme-analyst", 1, "&action=block")
	ev := evs[0].(map[string]any)
	if ev["action"] != "block" || ev["reason"] != "prompt_injection" || ev["status"].(float64) != 403 {
		t.Fatalf("event %v", ev)
	}
	f := ev["findings"].([]any)[0].(map[string]any)
	if f["kind"] != "prompt_injection" || f["severity"] != "high" {
		t.Fatalf("finding %v", f)
	}
	if ev["inspect_ms"].(float64) <= 0 {
		t.Fatal("inspect latency not recorded")
	}
}

func TestAuditNeverStoresRawSecrets(t *testing.T) {
	e := newEnv(t)
	e.do("POST", "/v1/chat/completions", "acme-app", chat("key AKIA" + "QWERTYUIOPASDFGH", false))
	e.waitEvents("acme-analyst", 1, "")
	r := e.do("GET", "/admin/api/events", "acme-analyst", nil)
	if strings.Contains(string(r.body), "AKIA" + "QWERTYUIOPASDFGH") {
		t.Fatal("audit log contains the raw secret")
	}
}

func TestStatsEndpoint(t *testing.T) {
	e := newEnv(t)
	e.do("POST", "/v1/chat/completions", "acme-app", chat("INJECT-ME", false))
	e.do("POST", "/v1/chat/completions", "acme-app", chat("hi", false))
	e.waitEvents("acme-analyst", 2, "")
	r := e.do("GET", "/admin/api/stats?window=15m", "acme-analyst", nil)
	st := r.json(t)
	if st["total"].(float64) != 2 || st["by_action"].(map[string]any)["block"].(float64) != 1 {
		t.Fatalf("stats %v", st)
	}
	if len(st["timeline"].([]any)) < 50 {
		t.Fatal("timeline too short")
	}
}

func TestAdminEndpointsRequirePermission(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/admin/api/events", "/admin/api/stats", "/admin/api/policy", "/admin/api/health"} {
		if r := e.do("GET", p, "acme-app", nil); r.status != 403 {
			t.Errorf("%s with app key: %d", p, r.status)
		}
		if r := e.do("GET", p, "", nil); r.status != 401 {
			t.Errorf("%s without key: %d", p, r.status)
		}
		if r := e.do("GET", p, "acme-analyst", nil); r.status != 200 {
			t.Errorf("%s with analyst key: %d", p, r.status)
		}
	}
}

func TestMeEndpoint(t *testing.T) {
	e := newEnv(t)
	m := e.do("GET", "/admin/api/me", "acme-admin", nil).json(t)
	if m["tenant"] != "acme" || m["role"] != "admin" {
		t.Fatalf("me %v", m)
	}
}

func TestLiveStreamDeliversEvents(t *testing.T) {
	e := newEnv(t)
	req, _ := http.NewRequest("GET", e.gw.URL+"/admin/api/stream?key="+e.keys["acme-analyst"], nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		t.Fatalf("stream status %d", resp.StatusCode)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		e.do("POST", "/v1/chat/completions", "globex-app", chat("globex traffic", false))
		e.do("POST", "/v1/chat/completions", "acme-app", chat("INJECT-ME live", false))
	}()
	sc := bufio.NewScanner(resp.Body)
	deadline := time.After(3 * time.Second)
	got := make(chan string, 1)
	go func() {
		for sc.Scan() {
			if d, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				got <- d
				return
			}
		}
	}()
	select {
	case d := <-got:
		if !strings.Contains(d, `"tenant":"acme"`) || !strings.Contains(d, `"action":"block"`) {
			t.Fatalf("unexpected first event %s", d)
		}
	case <-deadline:
		t.Fatal("no live event")
	}
}

func TestStreamKeyQueryOnlyForStream(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", "/admin/api/events?key="+e.keys["acme-analyst"], "", nil)
	if r.status != 401 {
		t.Fatalf("query-string keys must only work on /stream, got %d", r.status)
	}
}

func TestHealthAndReady(t *testing.T) {
	e := newEnv(t)
	if r := e.do("GET", "/healthz", "", nil); r.status != 200 {
		t.Fatal("healthz")
	}
	if r := e.do("GET", "/readyz", "", nil); r.status != 200 {
		t.Fatal("readyz")
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", "/healthz", "", nil)
	if r.header.Get("X-Content-Type-Options") != "nosniff" || r.header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("headers %v", r.header)
	}
}

func TestMetricsExposed(t *testing.T) {
	e := newEnv(t)
	e.do("POST", "/v1/chat/completions", "acme-app", chat("INJECT-ME", false))
	srv := e.app.Server.AdminHandler()
	rec := &recorder{header: http.Header{}}
	req, _ := http.NewRequest("GET", "/metrics", nil)
	srv.ServeHTTP(rec, req)
	body := rec.body.String()
	for _, want := range []string{`agentshield_requests_total{action="block",route="chat",tenant="acme"} 1`,
		"agentshield_inspect_seconds_bucket", `agentshield_findings_total{kind="prompt_injection"`} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %s", want)
		}
	}
}

type recorder struct {
	header http.Header
	body   strings.Builder
	code   int
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *recorder) WriteHeader(c int)           { r.code = c }
