package guard

import "sync"

// ReplayCache enforces bounded allow-once jti consumption (fail-closed at capacity).
type ReplayCache struct {
	mu   sync.Mutex
	seen map[string]int64
	max  int
}

func NewReplayCache(maxEntries int) *ReplayCache {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	return &ReplayCache{
		seen: make(map[string]int64),
		max:  maxEntries,
	}
}

func (c *ReplayCache) Admit(jti string, expUnix, nowUnix int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	for k, exp := range c.seen {
		if nowUnix >= exp {
			delete(c.seen, k)
		}
	}
	if _, exists := c.seen[jti]; exists {
		return reject("replay", "jti already consumed")
	}
	if len(c.seen) >= c.max {
		return reject("replay_cache_full", "fail-closed capacity reached")
	}
	c.seen[jti] = expUnix
	return nil
}
