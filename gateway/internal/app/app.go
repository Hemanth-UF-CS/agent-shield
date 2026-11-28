// Package app builds a running gateway from a Config. The binary and the
// end-to-end tests share this wiring, so tests exercise what ships.
package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/audit"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/auth"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/breaker"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/config"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/detector"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/inspect"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/mcp"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/metrics"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/policy"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/proxy"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/ratelimit"
	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/server"
)

type App struct {
	Server  *server.Server
	Metrics *metrics.M
	closers []func()
}

// Close flushes the audit log and releases connections, in reverse order.
func (a *App) Close() {
	for i := len(a.closers) - 1; i >= 0; i-- {
		a.closers[i]()
	}
}

func Build(ctx context.Context, cfg *config.Config, log *slog.Logger) (*App, error) {
	a := &App{}
	m := metrics.New()
	onChange := breaker.OnStateChange(func(name string, from, to breaker.State) {
		log.Warn("breaker", "name", name, "from", from.String(), "to", to.String())
		m.BreakerState.WithLabelValues(name).Set(float64(to))
	})
	var breakers []*breaker.Breaker

	var clf detector.Classifier
	if cfg.Detector.URL != "" {
		br := breaker.New("detector", 5, 5*time.Second, 2, onChange)
		breakers = append(breakers, br)
		clf = detector.New(cfg.Detector.URL, cfg.Detector.Timeout, br)
	} else {
		log.Warn("no detector configured; tenants with detector_failure=block will reject all prompts")
	}
	engine := inspect.NewEngine(clf)

	upstreams := map[string]*proxy.Upstream{}
	for _, u := range cfg.Upstreams {
		br := breaker.New("upstream:"+u.Name, 5, 10*time.Second, 1, onChange)
		breakers = append(breakers, br)
		upstreams[u.Name] = proxy.NewUpstream(u.Name, u.URL, u.Dialect, u.APIKey, u.Timeout, br)
	}

	keys := auth.NewKeyStore()
	tenants := map[string]*proxy.Tenant{}
	for i := range cfg.Tenants {
		t := &cfg.Tenants[i]
		pt := &proxy.Tenant{ID: t.ID, Policy: &t.Policy, Upstreams: map[string]*proxy.Upstream{}}
		for d, name := range t.Upstreams {
			pt.Upstreams[d] = upstreams[name]
		}
		tenants[t.ID] = pt
		for _, k := range t.Keys {
			if err := keys.Add(k.ID, k.SHA256, auth.Principal{Tenant: t.ID, Role: auth.Role(k.Role)}); err != nil {
				return nil, err
			}
		}
	}

	var store audit.Store = audit.NewMemory(20_000)
	if cfg.Postgres.DSN != "" {
		pg, err := connectPostgres(ctx, cfg.Postgres.DSN, log)
		if err != nil {
			return nil, fmt.Errorf("postgres: %w", err)
		}
		a.closers = append(a.closers, pg.Close)
		store = pg
	}
	hub := audit.NewHub()
	logger := audit.NewLogger(store, hub, audit.LoggerOpts{
		OnDrop:  m.AuditDropped.Inc,
		OnError: func(err error) { m.AuditErrors.Inc(); log.Error("audit write", "err", err) },
	})
	a.closers = append(a.closers, logger.Close)

	var limiter ratelimit.Limiter = ratelimit.NewLocal(time.Now)
	var rdb *redis.Client
	if cfg.Redis.Addr != "" {
		rdb = redis.NewClient(&redis.Options{Addr: cfg.Redis.Addr, DialTimeout: time.Second,
			ReadTimeout: 50 * time.Millisecond, WriteTimeout: 50 * time.Millisecond, PoolSize: 64})
		a.closers = append(a.closers, func() { _ = rdb.Close() })
		limiter = ratelimit.NewRedis(rdb, "agentshield:rl:", func(err error) {
			log.Debug("rate limiter degraded", "err", err)
		})
	}

	mcpServers := map[string]*mcp.Server{}
	for _, s := range cfg.MCPServers {
		mcpServers[s.Name] = mcp.NewServer(s.Name, s.URL, s.Timeout)
	}
	sessionKey := []byte(os.Getenv("AGENTSHIELD_SESSION_KEY"))
	if len(sessionKey) < 32 {
		log.Warn("AGENTSHIELD_SESSION_KEY unset or short; using a random per-process key (MCP sessions will not survive restarts or span replicas)")
		sessionKey = make([]byte, 32)
		_, _ = rand.Read(sessionKey)
	} else {
		sum := sha256.Sum256(sessionKey)
		sessionKey = sum[:]
	}

	a.Server = &server.Server{
		Keys: keys,
		Proxy: &proxy.Handler{Tenants: tenants, Engine: engine, Audit: logger, Metrics: m,
			MaxBody: cfg.Limits.MaxBodyBytes, Log: log},
		MCP: &mcp.Proxy{Servers: mcpServers, Engine: engine, Audit: logger, Metrics: m, MaxBody: cfg.Limits.MaxBodyBytes,
			SessionKy: sessionKey, Log: log,
			Policies: func(t string) *policy.Policy { return tenants[t].Policy }},
		Limiter: limiter, Store: store, Hub: hub, Metrics: m, Log: log, Breakers: breakers,
		Dashboard: cfg.DashboardDir,
	}

	a.Metrics = m
	return a, nil
}

// connectPostgres retries for a while: in Compose and Kubernetes the database
// often becomes ready after the gateway starts.
func connectPostgres(ctx context.Context, dsn string, log *slog.Logger) (*audit.Postgres, error) {
	var last error
	for i := 0; i < 30; i++ {
		pg, err := audit.NewPostgres(ctx, dsn)
		if err == nil {
			return pg, nil
		}
		last = err
		log.Info("waiting for postgres", "attempt", i+1, "err", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return nil, last
}
