package auth

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// KeyedLimiter is a token-bucket rate limiter per key (for example per client address).
// Memory is bounded: idle entries are evicted, and at maxKeys the oldest idle half is dropped.
type KeyedLimiter struct {
	mu      sync.Mutex
	entries map[string]*limiterEntry
	limit   rate.Limit
	burst   int
	maxKeys int
	ttl     time.Duration
	now     func() time.Time
}

type limiterEntry struct {
	lim  *rate.Limiter
	seen time.Time
}

func NewKeyedLimiter(perSecond float64, burst int) *KeyedLimiter {
	return &KeyedLimiter{entries: map[string]*limiterEntry{}, limit: rate.Limit(perSecond), burst: burst,
		maxKeys: 50000, ttl: 10 * time.Minute, now: time.Now}
}

// Allow consumes one token for key.
func (k *KeyedLimiter) Allow(key string) bool {
	now := k.now()
	k.mu.Lock()
	e, ok := k.entries[key]
	if !ok {
		if len(k.entries) >= k.maxKeys {
			k.evictLocked(now, true)
		}
		e = &limiterEntry{lim: rate.NewLimiter(k.limit, k.burst)}
		k.entries[key] = e
	}
	e.seen = now
	k.mu.Unlock()
	return e.lim.AllowN(now, 1)
}

// Sweep removes idle entries; call it periodically.
func (k *KeyedLimiter) Sweep() {
	k.mu.Lock()
	k.evictLocked(k.now(), false)
	k.mu.Unlock()
}

func (k *KeyedLimiter) evictLocked(now time.Time, force bool) {
	for key, e := range k.entries {
		if now.Sub(e.seen) > k.ttl {
			delete(k.entries, key)
		}
	}
	if force && len(k.entries) >= k.maxKeys {
		n := 0
		for key := range k.entries {
			delete(k.entries, key)
			if n++; n >= k.maxKeys/2 {
				break
			}
		}
	}
}

// Len returns the number of tracked keys.
func (k *KeyedLimiter) Len() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.entries)
}
