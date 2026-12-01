package httpclient_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
)

func startServer(t *testing.T, replies ...reply) *scriptedServer {
	t.Helper()
	s := &scriptedServer{replies: replies}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

func (s *scriptedServer) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.headers = append(s.headers, r.Header.Clone())
	s.methods = append(s.methods, r.Method)
	s.bodies = append(s.bodies, string(body))
	next := s.replies[min(len(s.headers), len(s.replies))-1]
	s.mu.Unlock()

	if next.hang {
		<-r.Context().Done()
		return
	}
	for key, value := range next.header {
		w.Header().Set(key, value)
	}
	w.WriteHeader(next.status)
	_, _ = w.Write([]byte(next.body))
}

func (s *scriptedServer) attempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.headers)
}

func (s *scriptedServer) requests() ([]string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.methods...), append([]string{}, s.bodies...)
}

func (s *scriptedServer) firstHeader() http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.headers[0]
}

func (c *fakeClock) Now() time.Time {
	return c.now
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	c.sleeps = append(c.sleeps, d)
	if c.onSleep != nil {
		c.onSleep()
	}
	return ctx.Err()
}

func testConfig(clock *fakeClock) httpclient.Config {
	cfg := httpclient.DefaultConfig(testUserAgent, slog.New(slog.DiscardHandler))
	cfg.Clock = clock
	cfg.BaseDelay = testBaseDelay
	cfg.MaxDelay = testMaxDelay
	cfg.MaxAttempts = testMaxAttempts
	cfg.MaxBodyBytes = testMaxBody
	return cfg
}

func status(code int) reply {
	return reply{status: code}
}

func retryAfter(code int, value string) reply {
	return reply{status: code, header: map[string]string{"Retry-After": value}}
}

func withHeader(code int, key, value string) reply {
	return reply{status: code, header: map[string]string{key: value}}
}

func ok(body string) reply {
	return reply{status: http.StatusOK, body: body}
}

func expand(template string, server *scriptedServer) string {
	return strings.NewReplacer("{server}", server.URL, "{host}", strings.TrimPrefix(server.URL, "http://")).Replace(template)
}

func exactly(d time.Duration) delayRange {
	return delayRange{min: d, max: d}
}

func assertSleeps(t *testing.T, got []time.Duration, want []delayRange) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("slept %v, want %d sleeps in %v", got, len(want), want)
	}
	for i, d := range got {
		if d < want[i].min || d > want[i].max {
			t.Errorf("sleep %d = %v, want within [%v, %v]", i, d, want[i].min, want[i].max)
		}
	}
}
