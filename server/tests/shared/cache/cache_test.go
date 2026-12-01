package cache_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/cache"
)

func TestGetOrFetchKeepsValueForTTL(t *testing.T) {
	tests := []struct {
		name      string
		elapsed   time.Duration
		wantCalls int32
	}{
		{name: "just before TTL", elapsed: testTTL - time.Nanosecond, wantCalls: 1},
		{name: "at TTL", elapsed: testTTL, wantCalls: 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := &fakeClock{now: testNow}
			c := newCache(clock)
			s := returning("1.4.2")

			mustGet(t, c, "react", s)
			clock.advance(tt.elapsed)
			value := mustGet(t, c, "react", s)

			if value != "1.4.2" {
				t.Errorf("value = %q, want %q", value, "1.4.2")
			}
			s.assertCalls(t, tt.wantCalls)
		})
	}
}

func TestGetOrFetchKeepsNotFoundForNegativeTTL(t *testing.T) {
	tests := []struct {
		name      string
		elapsed   time.Duration
		wantCalls int32
	}{
		{name: "just before negative TTL", elapsed: testNegativeTTL - time.Nanosecond, wantCalls: 1},
		{name: "at negative TTL", elapsed: testNegativeTTL, wantCalls: 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := &fakeClock{now: testNow}
			c := newCache(clock)
			s := failing(fmt.Errorf("fetch left-pad: %w", domain.ErrNotFound))

			_, first := c.GetOrFetch(t.Context(), "left-pad", s.fetch)
			clock.advance(tt.elapsed)
			_, second := c.GetOrFetch(t.Context(), "left-pad", s.fetch)

			for _, err := range []error{first, second} {
				if !errors.Is(err, domain.ErrNotFound) || err.Error() != "fetch left-pad: not found" {
					t.Errorf("GetOrFetch error = %v, want the fetch error", err)
				}
			}
			s.assertCalls(t, tt.wantCalls)
		})
	}
}

func TestGetOrFetchDoesNotKeepOtherErrors(t *testing.T) {
	tests := []error{
		domain.ErrNetwork,
		domain.ErrTimeout,
		domain.ErrRateLimited,
		domain.ErrUnauthorized,
		errors.New("unclassified"),
	}

	for _, fetchErr := range tests {
		t.Run(fetchErr.Error(), func(t *testing.T) {
			c := newCache(&fakeClock{now: testNow})
			s := failing(fetchErr)

			for range 2 {
				if _, err := c.GetOrFetch(t.Context(), "react", s.fetch); !errors.Is(err, fetchErr) {
					t.Fatalf("GetOrFetch error = %v, want %v", err, fetchErr)
				}
			}
			s.assertCalls(t, 2)
		})
	}
}

func TestGetOrFetchEvictsLeastRecentlyUsed(t *testing.T) {
	c := newCache(&fakeClock{now: testNow})
	a, b, extra := returning("a"), returning("b"), returning("c")

	mustGet(t, c, "a", a)
	mustGet(t, c, "b", b)
	mustGet(t, c, "a", a)
	mustGet(t, c, "c", extra)
	mustGet(t, c, "a", a)
	mustGet(t, c, "b", b)

	a.assertCalls(t, 1)
	b.assertCalls(t, 2)
}

func TestGetOrFetchReplacesExpiredEntryInPlace(t *testing.T) {
	clock := &fakeClock{now: testNow}
	c := newCache(clock)
	a, b := returning("a"), returning("b")

	mustGet(t, c, "a", a)
	clock.advance(testTTL / 2)
	mustGet(t, c, "b", b)
	clock.advance(testTTL / 2)
	mustGet(t, c, "a", a)
	mustGet(t, c, "a", a)
	mustGet(t, c, "b", b)

	a.assertCalls(t, 2)
	b.assertCalls(t, 1)
}

func TestGetOrFetchSharesConcurrentFetch(t *testing.T) {
	tests := []struct {
		name string
		want outcome
	}{
		{name: "value", want: outcome{value: "1.4.2"}},
		{name: "error", want: outcome{err: domain.ErrNetwork}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newCache(&fakeClock{now: testNow})
				s := blocking(tt.want.value)
				s.err = tt.want.err
				results := make(chan outcome, callers)

				for range callers {
					go func() {
						value, err := c.GetOrFetch(t.Context(), "react", s.fetch)
						results <- outcome{value: value, err: err}
					}()
				}
				synctest.Wait()
				s.assertCalls(t, 1)
				close(s.release)

				for range callers {
					if got := <-results; got.value != tt.want.value || !errors.Is(got.err, tt.want.err) {
						t.Errorf("GetOrFetch = %+v, want %+v", got, tt.want)
					}
				}
			})
		})
	}
}

func TestGetOrFetchLetsCallerGiveUpWithoutCancellingFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newCache(&fakeClock{now: testNow})
		s := blocking("1.4.2")
		ctx, cancel := context.WithCancel(t.Context())
		errs := make(chan error, 1)

		go func() {
			_, err := c.GetOrFetch(ctx, "react", s.fetch)
			errs <- err
		}()
		synctest.Wait()
		cancel()

		if err := <-errs; !errors.Is(err, context.Canceled) {
			t.Fatalf("GetOrFetch error = %v, want context.Canceled", err)
		}
		close(s.release)
		synctest.Wait()

		if value := mustGet(t, c, "react", s); value != "1.4.2" {
			t.Errorf("value = %q, want the result of the detached fetch", value)
		}
		s.assertCalls(t, 1)
	})
}

func TestDefaultClockIsSystemTime(t *testing.T) {
	clock := cache.DefaultConfig().Clock

	if drift := time.Since(clock.Now()); drift < 0 || drift > time.Second {
		t.Errorf("Now is %v away from the system time", drift)
	}
}

func TestGetReturnsFreshValues(t *testing.T) {
	tests := []struct {
		name    string
		put     bool
		elapsed time.Duration
		want    bool
	}{
		{name: "nothing cached"},
		{name: "value just put", put: true, want: true},
		{name: "just before TTL", put: true, elapsed: testTTL - time.Nanosecond, want: true},
		{name: "at TTL", put: true, elapsed: testTTL},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := &fakeClock{now: testNow}
			c := newCache(clock)
			if tt.put {
				c.Put("react", "18.3.1")
			}
			clock.advance(tt.elapsed)

			value, ok := c.Get("react")

			if ok != tt.want || (ok && value != "18.3.1") || (!ok && value != "") {
				t.Errorf("Get = %q, %v, want ok %v", value, ok, tt.want)
			}
		})
	}
}

func TestGetSkipsCachedError(t *testing.T) {
	c := newCache(&fakeClock{now: testNow})
	if _, err := c.GetOrFetch(t.Context(), "left-pad", failing(domain.ErrNotFound).fetch); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("GetOrFetch error = %v, want ErrNotFound", err)
	}

	if value, ok := c.Get("left-pad"); ok {
		t.Errorf("Get = %q, true, want no value for a cached error", value)
	}
}

func TestPutReplacesAndEvicts(t *testing.T) {
	c := newCache(&fakeClock{now: testNow})
	s := returning("fetched")

	mustGet(t, c, "a", s)
	c.Put("a", "put")
	c.Put("b", "b")
	c.Get("a")
	c.Put("c", "c")

	if value, ok := c.Get("a"); !ok || value != "put" {
		t.Errorf("Get(a) = %q, %v, want the value put over the fetched one", value, ok)
	}
	if _, ok := c.Get("b"); ok {
		t.Error("Get(b) = true, want it evicted as least recently used")
	}
	if value := mustGet(t, c, "a", s); value != "put" {
		t.Errorf("GetOrFetch(a) = %q, want the value put", value)
	}
	s.assertCalls(t, 1)
}
