package httpclient_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
)

func TestGetSendsUserAgentAndCallerHeaders(t *testing.T) {
	server := startServer(t, ok("{}"))
	client := httpclient.New(testConfig(&fakeClock{}))

	header := http.Header{}
	header.Set("Accept", "application/vnd.npm.install-v1+json")
	header.Set("User-Agent", "caller")
	if _, err := client.Get(t.Context(), httpclient.Request{URL: server.URL, Header: header}); err != nil {
		t.Fatalf("Get error = %v", err)
	}

	got := server.firstHeader()
	if ua := got.Get("User-Agent"); ua != testUserAgent {
		t.Errorf("User-Agent = %q, want %q", ua, testUserAgent)
	}
	if accept := got.Get("Accept"); accept != "application/vnd.npm.install-v1+json" {
		t.Errorf("Accept = %q, want the caller's value", accept)
	}
	if header.Get("User-Agent") != "caller" {
		t.Errorf("caller header was modified: %v", header)
	}
}

func TestGetReturnsBodyWithinLimit(t *testing.T) {
	tests := []struct {
		name      string
		reply     reply
		wantBody  string
		wantError bool
	}{
		{name: "200", reply: ok(`{"name":"react"}`), wantBody: `{"name":"react"}`},
		{name: "204 without body", reply: status(http.StatusNoContent), wantBody: ""},
		{name: "body exactly at the limit", reply: ok(strings.Repeat("a", testMaxBody)), wantBody: strings.Repeat("a", testMaxBody)},
		{name: "body one byte over the limit", reply: ok(strings.Repeat("a", testMaxBody+1)), wantError: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startServer(t, tt.reply)
			client := httpclient.New(testConfig(&fakeClock{}))

			body, err := client.Get(t.Context(), httpclient.Request{URL: server.URL})

			if tt.wantError {
				if !errors.Is(err, domain.ErrNetwork) {
					t.Fatalf("Get error = %v, want ErrNetwork", err)
				}
				if server.attempts() != 1 {
					t.Errorf("attempts = %d, want 1", server.attempts())
				}
				return
			}
			if err != nil {
				t.Fatalf("Get error = %v", err)
			}
			if string(body) != tt.wantBody || body == nil {
				t.Errorf("body = %q (nil: %t), want %q", body, body == nil, tt.wantBody)
			}
		})
	}
}

func TestGetRetriesTransientFailures(t *testing.T) {
	tests := []struct {
		name       string
		replies    []reply
		wantSleeps []delayRange
	}{
		{
			name:       "500 then success",
			replies:    []reply{status(http.StatusInternalServerError), ok("{}")},
			wantSleeps: []delayRange{{min: testBaseDelay / 2, max: testBaseDelay}},
		},
		{
			name:    "backoff doubles with every attempt",
			replies: []reply{status(http.StatusBadGateway), status(http.StatusServiceUnavailable), ok("{}")},
			wantSleeps: []delayRange{
				{min: testBaseDelay / 2, max: testBaseDelay},
				{min: testBaseDelay, max: 2 * testBaseDelay},
			},
		},
		{
			name:       "truncated body then success",
			replies:    []reply{{status: http.StatusOK, header: map[string]string{"Content-Length": "100"}, body: "{"}, ok("{}")},
			wantSleeps: []delayRange{{min: testBaseDelay / 2, max: testBaseDelay}},
		},
		{
			name:       "429 with Retry-After seconds",
			replies:    []reply{retryAfter(http.StatusTooManyRequests, "7"), ok("{}")},
			wantSleeps: []delayRange{exactly(7 * time.Second)},
		},
		{
			name:       "Retry-After equal to MaxDelay",
			replies:    []reply{retryAfter(http.StatusTooManyRequests, "10"), ok("{}")},
			wantSleeps: []delayRange{exactly(testMaxDelay)},
		},
		{
			name:       "503 with Retry-After date",
			replies:    []reply{retryAfter(http.StatusServiceUnavailable, testNow.Add(3*time.Second).Format(http.TimeFormat)), ok("{}")},
			wantSleeps: []delayRange{exactly(3 * time.Second)},
		},
		{
			name:       "malformed Retry-After falls back to backoff",
			replies:    []reply{retryAfter(http.StatusTooManyRequests, "soon"), ok("{}")},
			wantSleeps: []delayRange{{min: testBaseDelay / 2, max: testBaseDelay}},
		},
		{
			name:       "Retry-After in the past falls back to backoff",
			replies:    []reply{retryAfter(http.StatusTooManyRequests, testNow.Add(-time.Minute).Format(http.TimeFormat)), ok("{}")},
			wantSleeps: []delayRange{{min: testBaseDelay / 2, max: testBaseDelay}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startServer(t, tt.replies...)
			clock := &fakeClock{now: testNow}
			client := httpclient.New(testConfig(clock))

			body, err := client.Get(t.Context(), httpclient.Request{URL: server.URL})
			if err != nil {
				t.Fatalf("Get error = %v", err)
			}
			if string(body) != "{}" {
				t.Errorf("body = %q, want the body of the last reply", body)
			}
			if server.attempts() != len(tt.replies) {
				t.Errorf("attempts = %d, want %d", server.attempts(), len(tt.replies))
			}
			assertSleeps(t, clock.sleeps, tt.wantSleeps)
		})
	}
}

func TestGetCapsBackoffAtMaxDelay(t *testing.T) {
	server := startServer(t, status(http.StatusInternalServerError))
	clock := &fakeClock{}
	cfg := testConfig(clock)
	cfg.BaseDelay = 4 * time.Second
	cfg.MaxDelay = 5 * time.Second
	cfg.MaxAttempts = 4

	_, err := httpclient.New(cfg).Get(t.Context(), httpclient.Request{URL: server.URL})

	if !errors.Is(err, domain.ErrNetwork) {
		t.Fatalf("Get error = %v, want ErrNetwork", err)
	}
	assertSleeps(t, clock.sleeps, []delayRange{
		{min: 2 * time.Second, max: 4 * time.Second},
		{min: 2500 * time.Millisecond, max: 5 * time.Second},
		{min: 2500 * time.Millisecond, max: 5 * time.Second},
	})
}

func TestGetClassifiesFailures(t *testing.T) {
	tests := []struct {
		name         string
		reply        reply
		wantClass    error
		wantAttempts int
	}{
		{name: "404", reply: status(http.StatusNotFound), wantClass: domain.ErrNotFound, wantAttempts: 1},
		{name: "401", reply: status(http.StatusUnauthorized), wantClass: domain.ErrUnauthorized, wantAttempts: 1},
		{name: "403", reply: status(http.StatusForbidden), wantClass: domain.ErrUnauthorized, wantAttempts: 1},
		{name: "403 with the rate limit used up", reply: withHeader(http.StatusForbidden, "X-RateLimit-Remaining", "0"), wantClass: domain.ErrRateLimited, wantAttempts: 1},
		{name: "403 with requests left", reply: withHeader(http.StatusForbidden, "X-RateLimit-Remaining", "12"), wantClass: domain.ErrUnauthorized, wantAttempts: 1},
		{name: "403 asking to retry later", reply: retryAfter(http.StatusForbidden, "60"), wantClass: domain.ErrRateLimited, wantAttempts: 1},
		{name: "400", reply: status(http.StatusBadRequest), wantClass: domain.ErrNetwork, wantAttempts: 1},
		{name: "500 on every attempt", reply: status(http.StatusInternalServerError), wantClass: domain.ErrNetwork, wantAttempts: testMaxAttempts},
		{name: "429 on every attempt", reply: status(http.StatusTooManyRequests), wantClass: domain.ErrRateLimited, wantAttempts: testMaxAttempts},
		{name: "429 asking to wait an hour", reply: retryAfter(http.StatusTooManyRequests, "3600"), wantClass: domain.ErrRateLimited, wantAttempts: 1},
		{name: "503 asking to wait just over MaxDelay", reply: retryAfter(http.StatusServiceUnavailable, "11"), wantClass: domain.ErrNetwork, wantAttempts: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startServer(t, tt.reply)
			client := httpclient.New(testConfig(&fakeClock{now: testNow}))

			_, err := client.Get(t.Context(), httpclient.Request{URL: server.URL + "/react"})

			if !errors.Is(err, tt.wantClass) {
				t.Fatalf("Get error = %v, want %v", err, tt.wantClass)
			}
			if server.attempts() != tt.wantAttempts {
				t.Errorf("attempts = %d, want %d", server.attempts(), tt.wantAttempts)
			}
			for _, part := range []string{server.URL + "/react", http.StatusText(tt.reply.status)} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q does not mention %q", err, part)
				}
			}
		})
	}
}

func TestGetTimesOutEveryAttempt(t *testing.T) {
	server := startServer(t, reply{hang: true})
	cfg := testConfig(&fakeClock{})
	cfg.AttemptTimeout = testTimeout
	cfg.MaxAttempts = 2

	_, err := httpclient.New(cfg).Get(t.Context(), httpclient.Request{URL: server.URL})

	if !errors.Is(err, domain.ErrTimeout) {
		t.Fatalf("Get error = %v, want ErrTimeout", err)
	}
	if server.attempts() != 2 {
		t.Errorf("attempts = %d, want 2", server.attempts())
	}
}

func TestGetRetriesConnectionFailure(t *testing.T) {
	server := startServer(t, ok("{}"))
	server.Close()
	clock := &fakeClock{}

	_, err := httpclient.New(testConfig(clock)).Get(t.Context(), httpclient.Request{URL: server.URL})

	if !errors.Is(err, domain.ErrNetwork) {
		t.Fatalf("Get error = %v, want ErrNetwork", err)
	}
	if len(clock.sleeps) != testMaxAttempts-1 {
		t.Errorf("slept %d times, want %d", len(clock.sleeps), testMaxAttempts-1)
	}
}

func TestGetStopsWhenContextIsDone(t *testing.T) {
	t.Run("cancelled while waiting to retry", func(t *testing.T) {
		server := startServer(t, status(http.StatusInternalServerError))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		_, err := httpclient.New(testConfig(&fakeClock{onSleep: cancel})).Get(ctx, httpclient.Request{URL: server.URL})

		if !errors.Is(err, context.Canceled) || errors.Is(err, domain.ErrNetwork) {
			t.Fatalf("Get error = %v, want context.Canceled without a domain class", err)
		}
		if server.attempts() != 1 {
			t.Errorf("attempts = %d, want 1", server.attempts())
		}
	})

	t.Run("cancelled during the request", func(t *testing.T) {
		server := startServer(t, reply{hang: true})
		ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
		defer cancel()

		_, err := httpclient.New(testConfig(&fakeClock{})).Get(ctx, httpclient.Request{URL: server.URL})

		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, domain.ErrTimeout) {
			t.Fatalf("Get error = %v, want the caller's context error without a domain class", err)
		}
		if server.attempts() != 1 {
			t.Errorf("attempts = %d, want 1", server.attempts())
		}
	})

	t.Run("cancelled before the request", func(t *testing.T) {
		server := startServer(t, ok("{}"))
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := httpclient.New(testConfig(&fakeClock{})).Get(ctx, httpclient.Request{URL: server.URL})

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Get error = %v, want context.Canceled", err)
		}
		if server.attempts() != 0 {
			t.Errorf("attempts = %d, want 0", server.attempts())
		}
	})
}

func TestGetKeepsCredentialsOutOfLogsAndErrors(t *testing.T) {
	server := startServer(t, status(http.StatusInternalServerError))
	tests := []struct {
		name    string
		url     string
		wantLog bool
	}{
		{name: "password in URL and token in header", url: strings.Replace(server.URL, "http://", "http://user:"+secret+"@", 1), wantLog: true},
		{name: "invalid URL with password", url: "http://user:" + secret + "@registry:port/"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			cfg := testConfig(&fakeClock{})
			cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			header := http.Header{}
			header.Set("Authorization", "Bearer "+secret)

			_, err := httpclient.New(cfg).Get(t.Context(), httpclient.Request{URL: tt.url, Header: header})

			if err == nil {
				t.Fatal("Get error = nil, want a failure")
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error leaks the secret: %v", err)
			}
			if strings.Contains(logs.String(), secret) {
				t.Errorf("logs leak the secret:\n%s", logs.String())
			}
			if tt.wantLog && !strings.Contains(logs.String(), "retrying HTTP request") {
				t.Errorf("logs have no retries:\n%s", logs.String())
			}
		})
	}
}

func TestPostSendsBodyOnEveryAttempt(t *testing.T) {
	server := startServer(t, status(http.StatusServiceUnavailable), ok(`{"results":[]}`))
	client := httpclient.New(testConfig(&fakeClock{}))
	header := http.Header{}
	header.Set("Content-Type", "application/json")

	body, err := client.Post(t.Context(), httpclient.Request{URL: server.URL, Header: header}, []byte(`{"queries":[]}`))
	if err != nil {
		t.Fatalf("Post error = %v", err)
	}

	if string(body) != `{"results":[]}` {
		t.Errorf("body = %q, want the second reply", body)
	}
	methods, bodies := server.requests()
	if want := []string{http.MethodPost, http.MethodPost}; !reflect.DeepEqual(methods, want) {
		t.Errorf("methods = %v, want %v", methods, want)
	}
	if want := []string{`{"queries":[]}`, `{"queries":[]}`}; !reflect.DeepEqual(bodies, want) {
		t.Errorf("bodies = %q, want the same body on both attempts", bodies)
	}
	if contentType := server.firstHeader().Get("Content-Type"); contentType != "application/json" {
		t.Errorf("Content-Type = %q, want the caller's value", contentType)
	}
}

func TestPostReportsMethodAndClass(t *testing.T) {
	server := startServer(t, status(http.StatusTooManyRequests))
	client := httpclient.New(testConfig(&fakeClock{}))

	_, err := client.Post(t.Context(), httpclient.Request{URL: server.URL}, []byte(`{}`))

	if !errors.Is(err, domain.ErrRateLimited) || !strings.HasPrefix(err.Error(), "POST ") {
		t.Errorf("Post error = %v, want ErrRateLimited starting with POST", err)
	}
	if server.attempts() != testMaxAttempts {
		t.Errorf("attempts = %d, want %d", server.attempts(), testMaxAttempts)
	}
}

func TestGetSendsNoBody(t *testing.T) {
	server := startServer(t, ok("{}"))
	client := httpclient.New(testConfig(&fakeClock{}))

	if _, err := client.Get(t.Context(), httpclient.Request{URL: server.URL}); err != nil {
		t.Fatalf("Get error = %v", err)
	}

	methods, bodies := server.requests()
	if !reflect.DeepEqual(methods, []string{http.MethodGet}) || !reflect.DeepEqual(bodies, []string{""}) {
		t.Errorf("requests = %v with bodies %q, want one GET without a body", methods, bodies)
	}
}
