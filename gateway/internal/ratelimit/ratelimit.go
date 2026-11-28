// Package ratelimit enforces per-tenant request rates shared by all gateway
// replicas.
//
// The algorithm is GCRA (generic cell rate algorithm): one Redis key per
// tenant stores the "theoretical arrival time" (TAT). A request is allowed if
// TAT - now <= burst tolerance, and then TAT advances by one emission
// interval. It is equivalent to a token bucket but needs one value and one
// round trip, and the Lua script makes check-and-update atomic across
// replicas.
//
// If Redis is unreachable the limiter degrades to an in-process GCRA per
// replica rather than rejecting all traffic: with N replicas the effective
// limit becomes up to N times the configured rate. That is a deliberate
// availability trade-off; security decisions (inspection, authorization)
// never fail open, but rate limiting is a cost/abuse control.
package ratelimit

import (
	"context"
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

type Decision struct {
	Allowed    bool
	RetryAfter time.Duration
	Remaining  int
	Degraded   bool // decided locally because Redis was unavailable
}

type Limiter interface {
	Allow(ctx context.Context, key string, rps float64, burst int) Decision
}

// gcraScript returns {allowed, retry_after_us, remaining}.
// Time comes from the Redis server (TIME) so replica clock skew is irrelevant.
var gcraScript = redis.NewScript(`
local key = KEYS[1]
local interval = tonumber(ARGV[1])   -- microseconds per request
local tolerance = tonumber(ARGV[2])  -- burst * interval
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000000 + tonumber(t[2])
local tat = tonumber(redis.call('GET', key))
if tat == nil or tat < now then tat = now end
local new_tat = tat + interval
local allow_at = new_tat - tolerance
if allow_at > now then
  return {0, allow_at - now, 0}
end
local ttl_ms = math.ceil((new_tat - now) / 1000) + 1000
redis.call('SET', key, new_tat, 'PX', ttl_ms)
local remaining = math.floor((tolerance - (new_tat - now)) / interval)
return {1, 0, remaining}
`)

type Redis struct {
	rdb      redis.UniversalClient
	prefix   string
	timeout  time.Duration
	fallback *Local
	onError  func(error)
}

func NewRedis(rdb redis.UniversalClient, prefix string, onError func(error)) *Redis {
	return &Redis{rdb: rdb, prefix: prefix, timeout: 25 * time.Millisecond, fallback: NewLocal(time.Now), onError: onError}
}

func params(rps float64, burst int) (interval, tolerance int64) {
	interval = int64(math.Round(1e6 / rps))
	return interval, interval * int64(max(burst, 1))
}

func (r *Redis) Allow(ctx context.Context, key string, rps float64, burst int) Decision {
	if rps <= 0 {
		return Decision{Allowed: true, Remaining: -1}
	}
	interval, tol := params(rps, burst)
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	res, err := gcraScript.Run(ctx, r.rdb, []string{r.prefix + key},
		strconv.FormatInt(interval, 10), strconv.FormatInt(tol, 10)).Int64Slice()
	if err != nil || len(res) != 3 {
		if r.onError != nil {
			r.onError(err)
		}
		d := r.fallback.Allow(ctx, key, rps, burst)
		d.Degraded = true
		return d
	}
	return Decision{Allowed: res[0] == 1, RetryAfter: time.Duration(res[1]) * time.Microsecond, Remaining: int(res[2])}
}

// Local is the same algorithm in process memory.
type Local struct {
	mu  sync.Mutex
	tat map[string]int64
	now func() time.Time
}

func NewLocal(now func() time.Time) *Local { return &Local{tat: map[string]int64{}, now: now} }

func (l *Local) Allow(_ context.Context, key string, rps float64, burst int) Decision {
	if rps <= 0 {
		return Decision{Allowed: true, Remaining: -1}
	}
	interval, tol := params(rps, burst)
	now := l.now().UnixMicro()
	l.mu.Lock()
	defer l.mu.Unlock()
	tat := l.tat[key]
	if tat < now {
		tat = now
	}
	newTat := tat + interval
	if allowAt := newTat - tol; allowAt > now {
		return Decision{Allowed: false, RetryAfter: time.Duration(allowAt-now) * time.Microsecond}
	}
	l.tat[key] = newTat
	return Decision{Allowed: true, Remaining: int((tol - (newTat - now)) / interval)}
}
