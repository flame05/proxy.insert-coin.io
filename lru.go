package proxy

import (
	"container/list"
	"sync"
	"time"
)

// ttlLRU is a bounded, mutex-protected LRU map whose entries also expire.
// It is how every per-host or per-source table in this module stays bounded:
// a flood of random host names or source addresses only ever evicts older
// entries, it never grows memory.
type ttlLRU[K comparable, V any] struct {
	mu    sync.Mutex
	cap   int
	ll    *list.List
	items map[K]*list.Element
	now   func() time.Time
}

type lruItem[K comparable, V any] struct {
	key K
	val V
	exp time.Time // zero: never expires
}

func newTTLLRU[K comparable, V any](capacity int) *ttlLRU[K, V] {
	if capacity < 1 {
		capacity = 1
	}
	return &ttlLRU[K, V]{cap: capacity, ll: list.New(), items: make(map[K]*list.Element), now: time.Now}
}

// Get returns the live value for k and marks it recently used.
func (c *ttlLRU[K, V]) Get(k K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero V
	el, ok := c.items[k]
	if !ok {
		return zero, false
	}
	it := el.Value.(*lruItem[K, V])
	if !it.exp.IsZero() && !c.now().Before(it.exp) {
		c.ll.Remove(el)
		delete(c.items, k)
		return zero, false
	}
	c.ll.MoveToFront(el)
	return it.val, true
}

// Set stores v under k for ttl (0: until evicted), evicting the least
// recently used entry when full.
func (c *ttlLRU[K, V]) Set(k K, v V, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var exp time.Time
	if ttl > 0 {
		exp = c.now().Add(ttl)
	}
	if el, ok := c.items[k]; ok {
		it := el.Value.(*lruItem[K, V])
		it.val, it.exp = v, exp
		c.ll.MoveToFront(el)
		return
	}
	c.items[k] = c.ll.PushFront(&lruItem[K, V]{key: k, val: v, exp: exp})
	for c.ll.Len() > c.cap {
		last := c.ll.Back()
		c.ll.Remove(last)
		delete(c.items, last.Value.(*lruItem[K, V]).key)
	}
}

// GetOrSet returns the live value for k, or stores and returns mk() when
// there is none. It is atomic with respect to other calls.
func (c *ttlLRU[K, V]) GetOrSet(k K, ttl time.Duration, mk func() V) V {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		it := el.Value.(*lruItem[K, V])
		if it.exp.IsZero() || c.now().Before(it.exp) {
			c.ll.MoveToFront(el)
			return it.val
		}
		c.ll.Remove(el)
		delete(c.items, k)
	}
	v := mk()
	var exp time.Time
	if ttl > 0 {
		exp = c.now().Add(ttl)
	}
	c.items[k] = c.ll.PushFront(&lruItem[K, V]{key: k, val: v, exp: exp})
	for c.ll.Len() > c.cap {
		last := c.ll.Back()
		c.ll.Remove(last)
		delete(c.items, last.Value.(*lruItem[K, V]).key)
	}
	return v
}

// Delete removes k.
func (c *ttlLRU[K, V]) Delete(k K) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		c.ll.Remove(el)
		delete(c.items, k)
	}
}

// Len is the number of stored entries (expired ones included until touched).
func (c *ttlLRU[K, V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}
