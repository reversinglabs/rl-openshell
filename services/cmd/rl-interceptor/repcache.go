package main

import (
	"container/list"
	"sync"
	"time"

	"github.com/reversinglabs/rl-openshell/internal/hostname"
	"github.com/reversinglabs/rl-openshell/internal/rlclient"
)

type repCacheEntry struct {
	host    string
	rep     rlclient.NetworkReputation
	missing bool
	expires time.Time
}

// repCache bounds positive and negative results together, oldest insertion first.
type repCache struct {
	mu      sync.Mutex
	max     int
	now     func() time.Time
	entries map[string]*list.Element
	order   *list.List
}

func newRepCache(max int, now func() time.Time) *repCache {
	return &repCache{max: max, now: now, entries: make(map[string]*list.Element), order: list.New()}
}

func (c *repCache) lookup(host string) (repCacheEntry, bool) {
	host, ok := hostname.Canonical(host)
	if !ok {
		return repCacheEntry{}, false
	}
	e, ok := c.entries[host]
	if !ok {
		return repCacheEntry{}, false
	}
	entry := e.Value.(repCacheEntry)
	if !c.now().Before(entry.expires) {
		delete(c.entries, host)
		c.order.Remove(e)
		return repCacheEntry{}, false
	}
	return entry, true
}

func (c *repCache) get(host string) (rlclient.NetworkReputation, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.lookup(host)
	return e.rep, ok && !e.missing
}

func (c *repCache) missing(host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.lookup(host)
	return ok && e.missing
}

func (c *repCache) put(r rlclient.NetworkReputation) {
	ttl := 5 * time.Minute
	if r.Classification == "malicious" {
		ttl = time.Hour
	}
	c.insert(r.RequestedNetworkLocation, r, false, ttl)
}

func (c *repCache) putMissing(host string) {
	c.insert(host, rlclient.NetworkReputation{}, true, time.Minute)
}

func (c *repCache) insert(host string, r rlclient.NetworkReputation, missing bool, ttl time.Duration) {
	host, ok := hostname.Canonical(host)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.max <= 0 {
		return
	}
	// An omitted result from an overlapping lookup must not erase live evidence.
	if missing {
		if current, ok := c.lookup(host); ok && !current.missing {
			return
		}
	}
	if old, ok := c.entries[host]; ok {
		c.order.Remove(old)
	}
	c.entries[host] = c.order.PushBack(repCacheEntry{host: host, rep: r, missing: missing, expires: c.now().Add(ttl)})
	for len(c.entries) > c.max {
		oldest := c.order.Front()
		delete(c.entries, oldest.Value.(repCacheEntry).host)
		c.order.Remove(oldest)
	}
}

func (c *repCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
