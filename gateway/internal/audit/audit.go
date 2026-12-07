// Package audit records one event per gateway decision and serves them back
// to the dashboard.
//
// Writes never block the request path: events go into a bounded channel and a
// background writer batches them into the store. If the channel is full the
// event is counted as dropped (agentshield_audit_dropped_total) instead of
// adding latency to live traffic. Reads are always scoped by tenant; the
// tenant comes from the authenticated principal, never from query input.
package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/inspect"
)

type Event struct {
	ID           string            `json:"id"`
	Time         time.Time         `json:"time"`
	Tenant       string            `json:"tenant"`
	KeyID        string            `json:"key_id"`
	Route        string            `json:"route"` // chat, completions, messages, mcp
	Direction    string            `json:"direction"`
	Model        string            `json:"model,omitempty"`
	Tool         string            `json:"tool,omitempty"`
	Action       string            `json:"action"`
	Reason       string            `json:"reason,omitempty"`
	Findings     []inspect.Finding `json:"findings"`
	InspectMS    float64           `json:"inspect_ms"`
	DetectorMS   float64           `json:"detector_ms"`
	UpstreamMS   float64           `json:"upstream_ms"`
	Status       int               `json:"status"`
	ClientIP     string            `json:"client_ip,omitempty"`
	RequestBytes int               `json:"request_bytes"`
}

func NewID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type Query struct {
	Tenant string
	Since  time.Time
	Action string // optional filter
	Kind   string // optional: events having a finding of this kind
	Limit  int
}

type Stats struct {
	Window     string           `json:"window"`
	Total      int              `json:"total"`
	ByAction   map[string]int   `json:"by_action"`
	ByKind     map[string]int   `json:"by_kind"`
	ByRule     map[string]int   `json:"by_rule"`
	Timeline   []Bucket         `json:"timeline"`
	InspectP50 float64          `json:"inspect_p50_ms"`
	InspectP95 float64          `json:"inspect_p95_ms"`
	TopTools   map[string]int   `json:"top_denied_tools"`
	ByRoute    map[string]int   `json:"by_route"`
	Extra      map[string]int64 `json:"extra,omitempty"`
}

type Bucket struct {
	Start   time.Time `json:"start"`
	Total   int       `json:"total"`
	Blocked int       `json:"blocked"`
	Redact  int       `json:"redacted"`
}

type Store interface {
	Write(ctx context.Context, batch []Event) error
	List(ctx context.Context, q Query) ([]Event, error)
	Stats(ctx context.Context, tenant string, since time.Time, bucket time.Duration) (Stats, error)
}

// Hub fans events out to live subscribers (dashboard SSE). Slow subscribers
// miss events rather than slowing publishers.
type Hub struct {
	mu   sync.RWMutex
	subs map[chan Event]string // chan -> tenant
}

func NewHub() *Hub { return &Hub{subs: map[chan Event]string{}} }

func (h *Hub) Subscribe(tenant string) (<-chan Event, func()) {
	ch := make(chan Event, 64)
	h.mu.Lock()
	h.subs[ch] = tenant
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		if _, ok := h.subs[ch]; ok {
			delete(h.subs, ch)
			close(ch)
		}
		h.mu.Unlock()
	}
}

func (h *Hub) publish(e Event) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for ch, tenant := range h.subs {
		if tenant != e.Tenant {
			continue
		}
		select {
		case ch <- e:
		default:
		}
	}
}

type Logger struct {
	mu      sync.RWMutex // protects the queue from concurrent sends and close
	closed  bool
	store   Store
	hub     *Hub
	ch      chan Event
	batch   int
	flush   time.Duration
	dropped func()
	failed  func(error)
	wg      sync.WaitGroup
}

type LoggerOpts struct {
	Buffer    int
	BatchSize int
	Flush     time.Duration
	OnDrop    func()
	OnError   func(error)
}

func NewLogger(store Store, hub *Hub, o LoggerOpts) *Logger {
	if o.Buffer == 0 {
		o.Buffer = 10_000
	}
	if o.BatchSize == 0 {
		o.BatchSize = 200
	}
	if o.Flush == 0 {
		o.Flush = 250 * time.Millisecond
	}
	l := &Logger{store: store, hub: hub, ch: make(chan Event, o.Buffer), batch: o.BatchSize, flush: o.Flush,
		dropped: o.OnDrop, failed: o.OnError}
	l.wg.Add(1)
	go l.run()
	return l
}

func (l *Logger) Log(e Event) {
	if e.ID == "" {
		e.ID = NewID()
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.Findings == nil {
		e.Findings = []inspect.Finding{}
	}
	if !l.enqueue(e) && l.dropped != nil {
		l.dropped()
	}
}

func (l *Logger) enqueue(e Event) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return false
	}
	if l.hub != nil {
		l.hub.publish(e)
	}
	select {
	case l.ch <- e:
		return true
	default:
		return false
	}
}

// Close stops accepting events, drains the queue and waits for the final write.
// Concurrent callers all wait for that same drain.
func (l *Logger) Close() {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.ch)
	}
	l.mu.Unlock()
	l.wg.Wait()
}

func (l *Logger) run() {
	defer l.wg.Done()
	t := time.NewTicker(l.flush)
	defer t.Stop()
	buf := make([]Event, 0, l.batch)
	write := func() {
		if len(buf) == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := l.store.Write(ctx, buf); err != nil && l.failed != nil {
			l.failed(err)
		}
		cancel()
		buf = make([]Event, 0, l.batch)
	}
	for {
		select {
		case e, ok := <-l.ch:
			if !ok {
				write()
				return
			}
			buf = append(buf, e)
			if len(buf) >= l.batch {
				write()
			}
		case <-t.C:
			write()
		}
	}
}
