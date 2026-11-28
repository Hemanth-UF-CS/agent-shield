package audit

import (
	"context"
	"sort"
	"sync"
	"time"
)

// Memory keeps the most recent events per tenant in ring buffers. Used for
// local runs without Postgres and in tests.
type Memory struct {
	mu   sync.RWMutex
	cap  int
	ring map[string][]Event
	next map[string]int
	full map[string]bool
}

func NewMemory(perTenant int) *Memory {
	return &Memory{cap: perTenant, ring: map[string][]Event{}, next: map[string]int{}, full: map[string]bool{}}
}

func (m *Memory) Write(_ context.Context, batch []Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range batch {
		r := m.ring[e.Tenant]
		if r == nil {
			r = make([]Event, m.cap)
			m.ring[e.Tenant] = r
		}
		i := m.next[e.Tenant]
		r[i] = e
		i = (i + 1) % m.cap
		if i == 0 {
			m.full[e.Tenant] = true
		}
		m.next[e.Tenant] = i
	}
	return nil
}

func (m *Memory) snapshot(tenant string) []Event {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.ring[tenant]
	if r == nil {
		return nil
	}
	n := m.next[tenant]
	var out []Event
	if m.full[tenant] {
		out = append(out, r[n:]...)
	}
	out = append(out, r[:n]...)
	return out
}

func (m *Memory) List(_ context.Context, q Query) ([]Event, error) {
	evs := m.snapshot(q.Tenant)
	limit := q.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	var out []Event
	for i := len(evs) - 1; i >= 0 && len(out) < limit; i-- {
		e := evs[i]
		if e.Time.Before(q.Since) || (q.Action != "" && e.Action != q.Action) || (q.Kind != "" && !hasKind(e, q.Kind)) {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

func hasKind(e Event, k string) bool {
	for _, f := range e.Findings {
		if string(f.Kind) == k {
			return true
		}
	}
	return false
}

func (m *Memory) Stats(_ context.Context, tenant string, since time.Time, bucket time.Duration) (Stats, error) {
	var evs []Event
	for _, e := range m.snapshot(tenant) {
		if !e.Time.Before(since) {
			evs = append(evs, e)
		}
	}
	return Aggregate(evs, since, bucket), nil
}

// Aggregate computes dashboard statistics from a slice of events. Shared by
// the memory store and tests that compare it against the SQL version.
func Aggregate(evs []Event, since time.Time, bucket time.Duration) Stats {
	s := Stats{ByAction: map[string]int{}, ByKind: map[string]int{}, ByRule: map[string]int{},
		TopTools: map[string]int{}, ByRoute: map[string]int{}}
	nb := int(time.Since(since)/bucket) + 1
	if nb > 2000 || nb < 1 {
		nb = 1
	}
	s.Timeline = make([]Bucket, nb)
	start := since.Truncate(bucket)
	for i := range s.Timeline {
		s.Timeline[i].Start = start.Add(time.Duration(i) * bucket)
	}
	lat := make([]float64, 0, len(evs))
	for _, e := range evs {
		s.Total++
		s.ByAction[e.Action]++
		s.ByRoute[e.Route]++
		for _, f := range e.Findings {
			s.ByKind[string(f.Kind)]++
			s.ByRule[f.Rule]++
		}
		if e.Action == "block" && e.Tool != "" {
			s.TopTools[e.Tool]++
		}
		lat = append(lat, e.InspectMS)
		i := int(e.Time.Sub(start) / bucket)
		if i >= 0 && i < len(s.Timeline) {
			s.Timeline[i].Total++
			switch e.Action {
			case "block":
				s.Timeline[i].Blocked++
			case "redact":
				s.Timeline[i].Redact++
			}
		}
	}
	sort.Float64s(lat)
	s.InspectP50 = quantile(lat, 0.5)
	s.InspectP95 = quantile(lat, 0.95)
	return s
}

func quantile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(q * float64(len(sorted)-1))
	return sorted[i]
}
