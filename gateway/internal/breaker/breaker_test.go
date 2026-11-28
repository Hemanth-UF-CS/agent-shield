package breaker

import (
	"errors"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTest(threshold int) (*Breaker, *clock, *[]string) {
	c := &clock{t: time.Unix(0, 0)}
	var transitions []string
	b := New("t", threshold, 10*time.Second, 1, WithClock(c.now), OnStateChange(func(_ string, from, to State) {
		transitions = append(transitions, from.String()+"->"+to.String())
	}))
	return b, c, &transitions
}

func fail(b *Breaker) error {
	if err := b.Allow(); err != nil {
		return err
	}
	b.Record(false)
	return nil
}

func TestOpensAfterConsecutiveFailures(t *testing.T) {
	b, _, _ := newTest(3)
	for i := 0; i < 2; i++ {
		_ = fail(b)
	}
	if b.State() != Closed {
		t.Fatal("should still be closed after 2 failures")
	}
	_ = fail(b)
	if b.State() != Open {
		t.Fatal("should open after 3 failures")
	}
	if err := b.Allow(); !errors.Is(err, ErrOpen) {
		t.Fatalf("open breaker should reject, got %v", err)
	}
}

func TestSuccessResetsFailureCount(t *testing.T) {
	b, _, _ := newTest(3)
	_ = fail(b)
	_ = fail(b)
	_ = b.Allow()
	b.Record(true)
	_ = fail(b)
	_ = fail(b)
	if b.State() != Closed {
		t.Fatal("failures are consecutive; a success should reset the count")
	}
}

func TestHalfOpenProbeSuccessCloses(t *testing.T) {
	b, c, tr := newTest(1)
	_ = fail(b)
	c.add(11 * time.Second)
	if err := b.Allow(); err != nil {
		t.Fatalf("probe should be admitted after cooldown: %v", err)
	}
	if b.State() != HalfOpen {
		t.Fatal("should be half-open during probe")
	}
	if err := b.Allow(); !errors.Is(err, ErrOpen) {
		t.Fatal("only one probe allowed at a time")
	}
	b.Record(true)
	if b.State() != Closed {
		t.Fatal("successful probe should close")
	}
	want := []string{"closed->open", "open->half_open", "half_open->closed"}
	if len(*tr) != len(want) {
		t.Fatalf("transitions %v", *tr)
	}
	for i := range want {
		if (*tr)[i] != want[i] {
			t.Fatalf("transitions %v, want %v", *tr, want)
		}
	}
}

func TestHalfOpenProbeFailureReopens(t *testing.T) {
	b, c, _ := newTest(1)
	_ = fail(b)
	c.add(11 * time.Second)
	_ = b.Allow()
	b.Record(false)
	if b.State() != Open {
		t.Fatal("failed probe should reopen")
	}
	c.add(5 * time.Second)
	if !errors.Is(b.Allow(), ErrOpen) {
		t.Fatal("cooldown restarts after a failed probe")
	}
}

func TestConcurrentUse(t *testing.T) {
	b := New("c", 1000, time.Second, 4)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if b.Allow() == nil {
					b.Record(j%3 != 0)
				}
			}
		}(i)
	}
	wg.Wait()
}
