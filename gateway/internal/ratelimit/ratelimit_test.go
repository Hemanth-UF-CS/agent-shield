package ratelimit

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestLocalBurstThenRate(t *testing.T) {
	now := time.Unix(100, 0)
	l := NewLocal(func() time.Time { return now })
	ctx := context.Background()
	allowed := 0
	for i := 0; i < 20; i++ {
		if l.Allow(ctx, "t", 10, 5).Allowed {
			allowed++
		}
	}
	if allowed != 5 {
		t.Fatalf("burst of 5 expected, got %d", allowed)
	}
	d := l.Allow(ctx, "t", 10, 5)
	if d.Allowed || d.RetryAfter <= 0 || d.RetryAfter > 100*time.Millisecond {
		t.Fatalf("retry-after should be about one interval, got %+v", d)
	}
	now = now.Add(100 * time.Millisecond)
	if !l.Allow(ctx, "t", 10, 5).Allowed {
		t.Fatal("one request should be allowed after one interval")
	}
	if l.Allow(ctx, "t", 10, 5).Allowed {
		t.Fatal("only one")
	}
}

func TestLocalKeysIndependent(t *testing.T) {
	l := NewLocal(time.Now)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		l.Allow(ctx, "a", 1, 3)
	}
	if l.Allow(ctx, "a", 1, 3).Allowed {
		t.Fatal("a should be exhausted")
	}
	if !l.Allow(ctx, "b", 1, 3).Allowed {
		t.Fatal("b should be unaffected")
	}
}

func TestZeroRateMeansUnlimited(t *testing.T) {
	l := NewLocal(time.Now)
	for i := 0; i < 1000; i++ {
		if !l.Allow(context.Background(), "t", 0, 0).Allowed {
			t.Fatal("rps=0 should not limit")
		}
	}
}

func newRedis(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return mr, rdb
}

func TestRedisSharedAcrossReplicas(t *testing.T) {
	_, rdb := newRedis(t)
	// two limiter instances = two gateway replicas sharing Redis
	a := NewRedis(rdb, "rl:", nil)
	b := NewRedis(rdb, "rl:", nil)
	ctx := context.Background()
	allowed := 0
	for i := 0; i < 10; i++ {
		lim := a
		if i%2 == 1 {
			lim = b
		}
		d := lim.Allow(ctx, "tenant", 1, 4)
		if d.Degraded {
			t.Fatal("should not degrade with Redis up")
		}
		if d.Allowed {
			allowed++
		}
	}
	if allowed != 4 {
		t.Fatalf("replicas should share one budget of 4, got %d", allowed)
	}
}

func TestRedisConcurrentCallersRespectBudget(t *testing.T) {
	mr, rdb := newRedis(t)
	mr.SetTime(time.Unix(100, 0))
	lim := NewRedis(rdb, "rl:", nil)
	// Keep the fixture on the Redis path under the race detector.
	// Outage behavior is covered by TestRedisOutageDegradesToLocal.
	lim.timeout = 5 * time.Second
	var allowed, degraded atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := lim.Allow(context.Background(), "t", 1, 10)
			if d.Degraded {
				degraded.Add(1)
			}
			if d.Allowed {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := degraded.Load(); got != 0 {
		t.Fatalf("%d calls unexpectedly reached the local fallback", got)
	}
	if allowed.Load() != 10 {
		t.Fatalf("atomic script should admit exactly the burst, got %d", allowed.Load())
	}
}

func TestRedisOutageDegradesToLocal(t *testing.T) {
	mr, rdb := newRedis(t)
	var errs atomic.Int64
	lim := NewRedis(rdb, "rl:", func(error) { errs.Add(1) })
	mr.Close()
	d := lim.Allow(context.Background(), "t", 1, 2)
	if !d.Allowed || !d.Degraded {
		t.Fatalf("expected degraded local allow, got %+v", d)
	}
	lim.Allow(context.Background(), "t", 1, 2)
	if lim.Allow(context.Background(), "t", 1, 2).Allowed {
		t.Fatal("local fallback should still enforce the limit")
	}
	if errs.Load() == 0 {
		t.Fatal("error callback not invoked")
	}
}
