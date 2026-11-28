package inspect

import (
	"container/list"
	"crypto/sha256"
	"sync"
	"time"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/detector"
)

// verdictCache remembers classifier results for texts already seen.
//
// Chat APIs are stateless, so every turn resends the whole conversation. A
// 20-turn agent session would otherwise classify message 1 twenty times. Keys
// include the tenant so one tenant cannot learn from timing whether another
// tenant sent a given text.
type verdictCache struct {
	shards [16]cacheShard
	ttl    time.Duration
	now    func() time.Time
}

type cacheShard struct {
	mu    sync.Mutex
	cap   int
	ll    *list.List
	items map[[32]byte]*list.Element
}

type cacheEntry struct {
	key [32]byte
	res detector.Result
	exp time.Time
}

func newVerdictCache(capacity int, ttl time.Duration) *verdictCache {
	c := &verdictCache{ttl: ttl, now: time.Now}
	per := max(capacity/len(c.shards), 1)
	for i := range c.shards {
		c.shards[i] = cacheShard{cap: per, ll: list.New(), items: map[[32]byte]*list.Element{}}
	}
	return c
}

func cacheKey(tenant, text string) [32]byte {
	h := sha256.New()
	h.Write([]byte(tenant))
	h.Write([]byte{0})
	h.Write([]byte(text))
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

func (c *verdictCache) get(k [32]byte) (detector.Result, bool) {
	s := &c.shards[k[0]%byte(len(c.shards))]
	s.mu.Lock()
	defer s.mu.Unlock()
	el, ok := s.items[k]
	if !ok {
		return detector.Result{}, false
	}
	e := el.Value.(*cacheEntry)
	if c.now().After(e.exp) {
		s.ll.Remove(el)
		delete(s.items, k)
		return detector.Result{}, false
	}
	s.ll.MoveToFront(el)
	return e.res, true
}

func (c *verdictCache) put(k [32]byte, r detector.Result) {
	s := &c.shards[k[0]%byte(len(c.shards))]
	s.mu.Lock()
	defer s.mu.Unlock()
	if el, ok := s.items[k]; ok {
		el.Value.(*cacheEntry).res = r
		el.Value.(*cacheEntry).exp = c.now().Add(c.ttl)
		s.ll.MoveToFront(el)
		return
	}
	s.items[k] = s.ll.PushFront(&cacheEntry{key: k, res: r, exp: c.now().Add(c.ttl)})
	for s.ll.Len() > s.cap {
		old := s.ll.Back()
		s.ll.Remove(old)
		delete(s.items, old.Value.(*cacheEntry).key)
	}
}
