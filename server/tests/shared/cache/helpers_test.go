package cache_test

import (
	"context"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/shared/cache"
)

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newCache(clock *fakeClock) *cache.Cache[string] {
	return cache.New[string](cache.Config{
		TTL:         testTTL,
		NegativeTTL: testNegativeTTL,
		MaxEntries:  testMaxEntries,
		Clock:       clock,
	})
}

func returning(value string) *source {
	return &source{value: value}
}

func failing(err error) *source {
	return &source{err: err}
}

func blocking(value string) *source {
	return &source{value: value, release: make(chan struct{})}
}

func (s *source) fetch(ctx context.Context) (string, error) {
	s.calls.Add(1)
	if s.release != nil {
		select {
		case <-s.release:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return s.value, s.err
}

func (s *source) assertCalls(t *testing.T, want int32) {
	t.Helper()
	if got := s.calls.Load(); got != want {
		t.Errorf("fetch calls = %d, want %d", got, want)
	}
}

func mustGet(t *testing.T, c *cache.Cache[string], key string, s *source) string {
	t.Helper()
	value, err := c.GetOrFetch(t.Context(), key, s.fetch)
	if err != nil {
		t.Fatalf("GetOrFetch(%q) error = %v", key, err)
	}
	return value
}
