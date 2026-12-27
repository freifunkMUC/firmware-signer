package receiver

import (
	"net/netip"
	"sync"
	"time"
)

const maxClients = 10_000

type bucket struct {
	tokens float64
	last   time.Time
}

func (b *bucket) take(r Rate, now time.Time) bool {
	b.tokens = min(float64(r.Burst), b.tokens+now.Sub(b.last).Seconds()*r.PerSecond)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// limiter combines a bucket per client with an optional one for everybody.
type limiter struct {
	mu            sync.Mutex
	perIP, global Rate
	clients       map[netip.Prefix]*bucket
	all, overflow bucket
	now           func() time.Time
}

func newLimiter(perIP, global Rate) *limiter {
	return &limiter{perIP: perIP, global: global, clients: map[netip.Prefix]*bucket{}, now: time.Now}
}

// limitKey groups IPv6 by /64, the smallest block one caller normally owns.
func limitKey(a netip.Addr) netip.Prefix {
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return p
}

// allow takes the client's token first, so one caller cannot drain the global bucket.
func (l *limiter) allow(key netip.Prefix) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.clients[key]
	if b == nil {
		b = l.add(key, now)
	}
	if !b.take(l.perIP, now) {
		return false
	}
	return l.global.Burst == 0 || l.all.take(l.global, now)
}

// add bounds memory: idle clients are dropped, and beyond that new ones share a bucket.
func (l *limiter) add(key netip.Prefix, now time.Time) *bucket {
	if len(l.clients) >= maxClients {
		full := time.Duration(float64(l.perIP.Burst) / l.perIP.PerSecond * float64(time.Second))
		for k, b := range l.clients {
			if now.Sub(b.last) >= full {
				delete(l.clients, k)
			}
		}
		if len(l.clients) >= maxClients {
			return &l.overflow
		}
	}
	b := &bucket{tokens: float64(l.perIP.Burst), last: now}
	l.clients[key] = b
	return b
}

// slots bounds the requests in flight, in total and per client.
type slots struct {
	mu    sync.Mutex
	total int
	busy  map[netip.Prefix]int
}

func (s *slots) acquire(key netip.Prefix) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= maxConcurrent || s.busy[key] >= maxPerClient {
		return false
	}
	s.total++
	s.busy[key]++
	return true
}

func (s *slots) release(key netip.Prefix) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.busy[key]--; s.busy[key] == 0 {
		delete(s.busy, key)
	}
}
