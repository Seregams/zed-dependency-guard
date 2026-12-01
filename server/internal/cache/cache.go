package cache

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func DefaultConfig() Config {
	return Config{
		TTL:         defaultTTL,
		NegativeTTL: defaultNegativeTTL,
		MaxEntries:  defaultMaxEntries,
		Clock:       systemClock{},
	}
}

func New[V any](cfg Config) *Cache[V] {
	return &Cache[V]{cfg: cfg, entries: map[string]*list.Element{}, order: list.New()}
}

// GetOrFetch returns the value cached for key or calls fetch once for all concurrent callers. A value is
// cached for TTL, an ErrNotFound error for NegativeTTL, other errors not at all. fetch is detached from the
// cancellation of ctx, so it finishes for the other callers.
func (c *Cache[V]) GetOrFetch(ctx context.Context, key string, fetch Fetch[V]) (V, error) {
	if e, ok := c.lookupAndTouch(key); ok {
		return e.value, e.err
	}

	results := c.flights.DoChan(key, func() (any, error) {
		return c.fetchAndStore(context.WithoutCancel(ctx), key, fetch), nil
	})
	select {
	case result := <-results:
		e, _ := result.Val.(entry[V])
		return e.value, e.err
	case <-ctx.Done():
		var zero V
		return zero, fmt.Errorf("wait for %s: %w", key, ctx.Err())
	}
}

// Get returns the value cached for key while it is fresh; a cached error counts as none.
func (c *Cache[V]) Get(key string) (V, bool) {
	e, ok := c.lookupAndTouch(key)
	if !ok || e.err != nil {
		var zero V
		return zero, false
	}
	return e.value, true
}

func (c *Cache[V]) Put(key string, value V) {
	c.store(entry[V]{key: key, value: value}, c.cfg.TTL)
}

func (c *Cache[V]) fetchAndStore(ctx context.Context, key string, fetch Fetch[V]) entry[V] {
	if e, ok := c.lookupAndTouch(key); ok {
		return e
	}

	value, err := fetch(ctx)
	e := entry[V]{key: key, value: value, err: err}
	switch {
	case err == nil:
		c.store(e, c.cfg.TTL)
	case errors.Is(err, domain.ErrNotFound):
		c.store(e, c.cfg.NegativeTTL)
	}
	return e
}

func (c *Cache[V]) lookupAndTouch(key string) (entry[V], bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	element, ok := c.entries[key]
	if !ok {
		return entry[V]{}, false
	}
	e, _ := element.Value.(entry[V])
	if !c.cfg.Clock.Now().Before(e.expiresAt) {
		return entry[V]{}, false
	}
	c.order.MoveToFront(element)
	return e, true
}

func (c *Cache[V]) store(e entry[V], ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	e.expiresAt = c.cfg.Clock.Now().Add(ttl)
	if element, ok := c.entries[e.key]; ok {
		element.Value = e
		c.order.MoveToFront(element)
		return
	}
	c.entries[e.key] = c.order.PushFront(e)
	if c.order.Len() > c.cfg.MaxEntries {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		evicted, _ := oldest.Value.(entry[V])
		delete(c.entries, evicted.key)
	}
}

func (systemClock) Now() time.Time {
	return time.Now()
}
