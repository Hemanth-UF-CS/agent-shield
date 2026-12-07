package audit

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/inspect"
)

func ev(tenant, action string, ago time.Duration, kinds ...inspect.Kind) Event {
	e := Event{ID: NewID(), Time: time.Now().Add(-ago).UTC(), Tenant: tenant, KeyID: "k", Route: "chat",
		Direction: "request", Action: action, InspectMS: float64(ago.Milliseconds() % 50)}
	for _, k := range kinds {
		e.Findings = append(e.Findings, inspect.Finding{Kind: k, Rule: "r/" + string(k), Severity: inspect.SevHigh})
	}
	return e
}

func TestMemoryRingKeepsNewest(t *testing.T) {
	m := NewMemory(3)
	for i := 0; i < 5; i++ {
		e := ev("a", "allow", 0)
		e.Reason = fmt.Sprint(i)
		_ = m.Write(context.Background(), []Event{e})
	}
	got, _ := m.List(context.Background(), Query{Tenant: "a", Limit: 10})
	if len(got) != 3 || got[0].Reason != "4" || got[2].Reason != "2" {
		t.Fatalf("want newest three, newest first; got %+v", got)
	}
}

func TestMemoryTenantIsolationAndFilters(t *testing.T) {
	m := NewMemory(100)
	_ = m.Write(context.Background(), []Event{
		ev("a", "block", time.Minute, inspect.KindInjection),
		ev("a", "allow", time.Minute),
		ev("a", "redact", 2*time.Hour, inspect.KindSecret),
		ev("b", "block", time.Minute, inspect.KindInjection),
	})
	got, _ := m.List(context.Background(), Query{Tenant: "a", Since: time.Now().Add(-time.Hour)})
	if len(got) != 2 {
		t.Fatalf("window filter: %d", len(got))
	}
	for _, e := range got {
		if e.Tenant != "a" {
			t.Fatal("leaked another tenant's event")
		}
	}
	got, _ = m.List(context.Background(), Query{Tenant: "a", Action: "block"})
	if len(got) != 1 {
		t.Fatal("action filter")
	}
	got, _ = m.List(context.Background(), Query{Tenant: "a", Kind: "secret"})
	if len(got) != 1 {
		t.Fatal("kind filter")
	}
}

func TestAggregate(t *testing.T) {
	since := time.Now().Add(-10 * time.Minute)
	evs := []Event{ev("a", "block", time.Minute, inspect.KindInjection), ev("a", "allow", 2*time.Minute),
		ev("a", "redact", 3*time.Minute, inspect.KindSecret, inspect.KindPII)}
	evs[0].Tool = "repo/delete_repository"
	s := Aggregate(evs, since, time.Minute)
	if s.Total != 3 || s.ByAction["block"] != 1 || s.ByKind["secret"] != 1 || s.ByKind["pii"] != 1 {
		t.Fatalf("stats %+v", s)
	}
	if s.TopTools["repo/delete_repository"] != 1 {
		t.Fatal("denied tools not counted")
	}
	blocked := 0
	for _, b := range s.Timeline {
		blocked += b.Blocked
	}
	if blocked != 1 || len(s.Timeline) < 10 {
		t.Fatalf("timeline %+v", s.Timeline)
	}
}

type countingStore struct {
	*Memory
	writes atomic.Int64
}

func (c *countingStore) Write(ctx context.Context, b []Event) error {
	c.writes.Add(1)
	return c.Memory.Write(ctx, b)
}

func TestLoggerBatchesAndDrainsOnClose(t *testing.T) {
	st := &countingStore{Memory: NewMemory(10_000)}
	l := NewLogger(st, nil, LoggerOpts{BatchSize: 100, Flush: time.Hour})
	for i := 0; i < 1050; i++ {
		l.Log(ev("a", "allow", 0))
	}
	l.Close()
	got, _ := st.List(context.Background(), Query{Tenant: "a", Limit: 1000})
	if len(got) != 1000 { // List caps at 1000
		t.Fatalf("got %d", len(got))
	}
	s, _ := st.Stats(context.Background(), "a", time.Now().Add(-time.Hour), time.Minute)
	if s.Total != 1050 {
		t.Fatalf("lost events: %d of 1050", s.Total)
	}
	if w := st.writes.Load(); w < 10 || w > 12 {
		t.Fatalf("expected ~11 batched writes, got %d", w)
	}
}

type blockingStore struct{ release chan struct{} }

func (b *blockingStore) Write(context.Context, []Event) error { <-b.release; return nil }
func (b *blockingStore) List(context.Context, Query) ([]Event, error) {
	return nil, nil
}
func (b *blockingStore) Stats(context.Context, string, time.Time, time.Duration) (Stats, error) {
	return Stats{}, nil
}

func TestLoggerNeverBlocksCallers(t *testing.T) {
	st := &blockingStore{release: make(chan struct{})}
	var dropped atomic.Int64
	l := NewLogger(st, nil, LoggerOpts{Buffer: 10, BatchSize: 1, OnDrop: func() { dropped.Add(1) }})
	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			l.Log(ev("a", "allow", 0))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Log blocked on a stuck store")
	}
	if dropped.Load() == 0 {
		t.Fatal("expected drops to be counted")
	}
	close(st.release)
	l.Close()
}

func TestLoggerCloseRacingWithLogAccountsForEvents(t *testing.T) {
	const workers, eventsPerWorker = 8, 50
	store := NewMemory(workers*eventsPerWorker + 1)
	hub := NewHub()
	live, unsubscribe := hub.Subscribe("a")
	defer unsubscribe()

	var dropped atomic.Int64
	l := NewLogger(store, hub, LoggerOpts{
		Buffer: workers * eventsPerWorker,
		OnDrop: func() { dropped.Add(1) },
	})
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < eventsPerWorker; j++ {
				l.Log(ev("a", "allow", 0))
			}
		}()
	}
	wg.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			<-start
			l.Close()
		}()
	}
	close(start)
	wg.Wait()

	for len(live) > 0 {
		<-live
	}
	l.Log(ev("a", "allow", 0))
	select {
	case <-live:
		t.Fatal("event published after Logger.Close")
	default:
	}

	s, err := store.Stats(context.Background(), "a", time.Now().Add(-time.Hour), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := int64(s.Total)+dropped.Load(), int64(workers*eventsPerWorker+1); got != want {
		t.Fatalf("stored %d and dropped %d, want %d total", s.Total, dropped.Load(), want)
	}
}

func TestHubDeliversOnlyOwnTenant(t *testing.T) {
	h := NewHub()
	chA, cancelA := h.Subscribe("a")
	defer cancelA()
	chB, cancelB := h.Subscribe("b")
	defer cancelB()
	l := NewLogger(NewMemory(10), h, LoggerOpts{})
	defer l.Close()
	l.Log(ev("a", "block", 0))
	select {
	case e := <-chA:
		if e.Tenant != "a" {
			t.Fatal("wrong tenant")
		}
	case <-time.After(time.Second):
		t.Fatal("no event for a")
	}
	select {
	case e := <-chB:
		t.Fatalf("tenant b received %+v", e)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestHubUnsubscribeIsIdempotent(t *testing.T) {
	h := NewHub()
	_, cancel := h.Subscribe("a")
	cancel()
	cancel()
	h.publish(ev("a", "allow", 0))
}

// ---- Postgres integration ---------------------------------------------------
// Runs when AGENTSHIELD_TEST_PG is set, e.g.
// AGENTSHIELD_TEST_PG=postgres://agentshield_test:agentshield_test@localhost/agentshield_test

func pg(t *testing.T) *Postgres {
	t.Helper()
	dsn := os.Getenv("AGENTSHIELD_TEST_PG")
	if dsn == "" {
		t.Skip("AGENTSHIELD_TEST_PG not set")
	}
	p, err := NewPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func TestPostgresRoundTrip(t *testing.T) {
	p := pg(t)
	ctx := context.Background()
	tenant := "pgtest-" + NewID()[:8]
	in := ev(tenant, "block", time.Second, inspect.KindInjection)
	in.Tool = "repo/delete_repository"
	if err := p.Write(ctx, []Event{in, ev(tenant, "allow", 2*time.Second)}); err != nil {
		t.Fatal(err)
	}
	got, err := p.List(ctx, Query{Tenant: tenant, Since: time.Now().Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != in.ID || got[0].Findings[0].Kind != inspect.KindInjection ||
		got[0].Findings[0].Severity != inspect.SevHigh {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	got, _ = p.List(ctx, Query{Tenant: tenant, Kind: "prompt_injection"})
	if len(got) != 1 {
		t.Fatalf("jsonb kind filter returned %d", len(got))
	}
	st, err := p.Stats(ctx, tenant, time.Now().Add(-time.Hour), time.Minute)
	if err != nil || st.Total != 2 || st.ByAction["block"] != 1 {
		t.Fatalf("stats %+v %v", st, err)
	}
	// idempotent on retry
	if err := p.Write(ctx, []Event{in}); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresRowLevelSecurity(t *testing.T) {
	p := pg(t)
	ctx := context.Background()
	a, b := "rls-a-"+NewID()[:6], "rls-b-"+NewID()[:6]
	_ = p.Write(ctx, []Event{ev(a, "block", 0), ev(b, "block", 0)})

	// Bypass the WHERE clause entirely: RLS must still hide b's rows from a.
	var n int
	err := p.withTenant(ctx, a, func(tx pgxTx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE tenant = $1", b).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("tenant %s could see %d rows of tenant %s", a, n, b)
	}
	// and writing a row for another tenant inside a's context is refused
	err = p.withTenant(ctx, a, func(tx pgxTx) error {
		_, err := tx.Exec(ctx, `INSERT INTO audit_events (id, ts, tenant, key_id, route, direction, action,
			inspect_ms, detector_ms, upstream_ms, status, request_bytes) VALUES ($1, now(), $2, 'k','chat','request','allow',0,0,0,200,0)`,
			NewID(), b)
		return err
	})
	if err == nil {
		t.Fatal("cross-tenant insert should violate the RLS check")
	}
}
