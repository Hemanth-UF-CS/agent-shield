// Package breaker implements a consecutive-failure circuit breaker.
//
// Closed: calls pass; after Threshold consecutive failures it opens.
// Open: calls fail fast with ErrOpen until Cooldown elapses.
// Half-open: up to Probes calls pass; one success closes, one failure reopens.
package breaker

import (
	"errors"
	"sync"
	"time"
)

type State int

const (
	Closed State = iota
	Open
	HalfOpen
)

func (s State) String() string {
	return [...]string{"closed", "open", "half_open"}[s]
}

var ErrOpen = errors.New("circuit open")

type Breaker struct {
	Name      string
	threshold int
	cooldown  time.Duration
	probes    int
	now       func() time.Time
	onChange  func(name string, from, to State)

	mu       sync.Mutex
	state    State
	failures int
	openedAt time.Time
	inflight int
}

type Option func(*Breaker)

func WithClock(now func() time.Time) Option { return func(b *Breaker) { b.now = now } }
func OnStateChange(f func(name string, from, to State)) Option {
	return func(b *Breaker) { b.onChange = f }
}

func New(name string, threshold int, cooldown time.Duration, probes int, opts ...Option) *Breaker {
	b := &Breaker{Name: name, threshold: max(threshold, 1), cooldown: cooldown, probes: max(probes, 1), now: time.Now}
	for _, o := range opts {
		o(b)
	}
	return b
}

// Allow must be paired with exactly one Record when it returns nil.
func (b *Breaker) Allow() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case Open:
		if b.now().Sub(b.openedAt) < b.cooldown {
			return ErrOpen
		}
		b.transition(HalfOpen)
		fallthrough
	case HalfOpen:
		if b.inflight >= b.probes {
			return ErrOpen
		}
		b.inflight++
	}
	return nil
}

func (b *Breaker) Record(ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch b.state {
	case HalfOpen:
		b.inflight = max(b.inflight-1, 0)
		if ok {
			b.failures = 0
			b.transition(Closed)
		} else {
			b.trip()
		}
	case Closed:
		if ok {
			b.failures = 0
			return
		}
		b.failures++
		if b.failures >= b.threshold {
			b.trip()
		}
	case Open:
		// a call admitted before the breaker opened finished late; ignore
	}
}

func (b *Breaker) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

func (b *Breaker) trip() {
	b.openedAt = b.now()
	b.inflight = 0
	b.transition(Open)
}

func (b *Breaker) transition(to State) {
	from := b.state
	if from == to {
		return
	}
	b.state = to
	if b.onChange != nil {
		b.onChange(b.Name, from, to)
	}
}
