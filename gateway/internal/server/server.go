// Package server wires routes, middleware and the admin API.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/audit"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/auth"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/breaker"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/mcp"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/metrics"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/proxy"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/ratelimit"
)

type Server struct {
	Keys      *auth.KeyStore
	Proxy     *proxy.Handler
	MCP       *mcp.Proxy
	Limiter   ratelimit.Limiter
	Store     audit.Store
	Hub       *audit.Hub
	Metrics   *metrics.M
	Log       *slog.Logger
	Breakers  []*breaker.Breaker
	Dashboard string // directory with the built dashboard, optional
	Ready     func() error
}

// Handler is the public listener: model APIs, MCP, admin API, dashboard.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	llm := func(h http.Handler) http.Handler { return s.authn(s.rateLimit(h)) }

	mux.Handle("POST /v1/chat/completions", llm(s.Proxy.LLM("openai", "chat", "/v1/chat/completions")))
	mux.Handle("POST /v1/completions", llm(s.Proxy.LLM("openai", "completions", "/v1/completions")))
	mux.Handle("POST /anthropic/v1/messages", llm(s.Proxy.LLM("anthropic", "messages", "/v1/messages")))
	mux.Handle("POST /anthropic/v1/messages/count_tokens",
		llm(s.Proxy.LLM("anthropic", "count_tokens", "/v1/messages/count_tokens")))
	mux.Handle("/mcp/{server}", llm(s.MCP))

	mux.Handle("GET /admin/api/me", s.authn(http.HandlerFunc(s.me)))
	mux.Handle("GET /admin/api/events", s.authn(s.require(auth.PermReadEvents, http.HandlerFunc(s.events))))
	mux.Handle("GET /admin/api/stats", s.authn(s.require(auth.PermReadEvents, http.HandlerFunc(s.stats))))
	mux.Handle("GET /admin/api/stream", s.authn(s.require(auth.PermReadEvents, http.HandlerFunc(s.stream))))
	mux.Handle("GET /admin/api/policy", s.authn(s.require(auth.PermReadPolicy, http.HandlerFunc(s.policy))))
	mux.Handle("GET /admin/api/health", s.authn(s.require(auth.PermReadEvents, http.HandlerFunc(s.health))))

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.Ready != nil {
			if err := s.Ready(); err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	if s.Dashboard != "" {
		fs := http.FileServer(http.Dir(s.Dashboard))
		mux.Handle("GET /dashboard/", http.StripPrefix("/dashboard/", spa(fs, s.Dashboard)))
		mux.Handle("GET /{$}", http.RedirectHandler("/dashboard/", http.StatusFound))
	}
	return securityHeaders(recoverer(s.Log, mux))
}

// AdminHandler serves /metrics on an internal port with no auth.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(s.Metrics.Registry, promhttp.HandlerOpts{}))
	return mux
}

func (s *Server) authn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := auth.FromRequest(r)
		// EventSource cannot set headers; the dashboard passes the key as a
		// query parameter for the live stream only.
		if key == "" && r.URL.Path == "/admin/api/stream" {
			key = r.URL.Query().Get("key")
		}
		p, err := s.Keys.Authenticate(key)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agentshield"`)
			writeErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
	})
}

func (s *Server) require(perm auth.Permission, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFrom(r.Context())
		if !p.Can(perm) {
			writeErr(w, http.StatusForbidden, "missing permission "+string(perm))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := auth.PrincipalFrom(r.Context())
		pol := s.Proxy.Tenants[p.Tenant].Policy
		d := s.Limiter.Allow(r.Context(), p.Tenant, pol.RateLimit.RPS, pol.RateLimit.Burst)
		if d.Degraded {
			s.Metrics.RateDegraded.Inc()
		}
		if !d.Allowed {
			s.Metrics.RateLimited.WithLabelValues(p.Tenant).Inc()
			w.Header().Set("Retry-After", strconv.Itoa(int(d.RetryAfter.Seconds())+1))
			writeErr(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		if d.Remaining >= 0 {
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(d.Remaining))
		}
		next.ServeHTTP(w, r)
	})
}

// ---- admin API ------------------------------------------------------------
// Every handler takes the tenant from the authenticated principal. There is
// no tenant parameter to tamper with.

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFrom(r.Context())
	writeJSON(w, map[string]any{"tenant": p.Tenant, "key_id": p.KeyID, "role": p.Role})
}

func parseWindow(r *http.Request, def time.Duration) time.Duration {
	if v := r.URL.Query().Get("window"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 && d <= 7*24*time.Hour {
			return d
		}
	}
	return def
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFrom(r.Context())
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	evs, err := s.Store.List(r.Context(), audit.Query{Tenant: p.Tenant,
		Since: time.Now().Add(-parseWindow(r, 24*time.Hour)), Action: r.URL.Query().Get("action"),
		Kind: r.URL.Query().Get("kind"), Limit: limit})
	if err != nil {
		s.Log.Error("list events", "err", err)
		writeErr(w, http.StatusInternalServerError, "could not load events")
		return
	}
	if evs == nil {
		evs = []audit.Event{}
	}
	writeJSON(w, map[string]any{"events": evs})
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFrom(r.Context())
	window := parseWindow(r, time.Hour)
	bucket := window / 60
	if bucket < time.Second {
		bucket = time.Second
	}
	st, err := s.Store.Stats(r.Context(), p.Tenant, time.Now().Add(-window), bucket)
	if err != nil {
		s.Log.Error("stats", "err", err)
		writeErr(w, http.StatusInternalServerError, "could not compute stats")
		return
	}
	st.Window = window.String()
	writeJSON(w, st)
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFrom(r.Context())
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	ch, cancel := s.Hub.Subscribe(p.Tenant)
	defer cancel()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case e, ok := <-ch:
			if !ok {
				return
			}
			b, _ := json.Marshal(e)
			_, _ = fmt.Fprintf(w, "event: audit\ndata: %s\n\n", b)
			fl.Flush()
		}
	}
}

func (s *Server) policy(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFrom(r.Context())
	writeJSON(w, s.Proxy.Tenants[p.Tenant].Policy)
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	out := map[string]string{}
	for _, b := range s.Breakers {
		out[b.Name] = b.State().String()
	}
	writeJSON(w, map[string]any{"breakers": out})
}

// ---- helpers ----------------------------------------------------------------

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": msg, "type": "agentshield_error"}})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'")
		next.ServeHTTP(w, r)
	})
}

func recoverer(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v)
				}
				log.Error("panic", "path", r.URL.Path, "panic", v)
				writeErr(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// spa serves index.html for client-side routes.
func spa(fs http.Handler, dir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "" || r.URL.Path == "/" {
			http.ServeFile(w, r, dir+"/index.html")
			return
		}
		fs.ServeHTTP(w, r)
	})
}
