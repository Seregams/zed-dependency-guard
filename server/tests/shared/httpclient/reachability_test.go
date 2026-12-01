package httpclient_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
)

func TestUnreachableHostIsLoggedOnce(t *testing.T) {
	server := startServer(t, reply{hang: true}, reply{hang: true}, reply{hang: true}, reply{hang: true}, ok("{}"))
	clock := &fakeClock{}
	var logs bytes.Buffer
	cfg := testConfig(clock)
	cfg.AttemptTimeout = testTimeout
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	client := httpclient.New(cfg)
	get := func() error {
		_, err := client.Get(t.Context(), httpclient.Request{URL: server.URL})
		return err
	}

	lost := get()
	stillLost := get()
	sleepsWhileLost := len(clock.sleeps)
	back, again := get(), get()

	if !errors.Is(lost, domain.ErrTimeout) || !errors.Is(stillLost, domain.ErrTimeout) {
		t.Fatalf("errors while unreachable = %v, %v, want ErrTimeout", lost, stillLost)
	}
	if back != nil || again != nil {
		t.Fatalf("errors once back = %v, %v, want none", back, again)
	}
	if server.attempts() != testMaxAttempts+3 || sleepsWhileLost != testMaxAttempts-1 {
		t.Errorf("attempts = %d with %d sleeps, want %d attempts and retries only before the host was known unreachable",
			server.attempts(), sleepsWhileLost, testMaxAttempts+3)
	}
	host := hostOf(t, server.URL)
	want := []string{
		`level=WARN msg="host unreachable: what needs it stays unknown until it answers again" host=` + host,
		`level=INFO msg="host reachable again" host=` + host,
	}
	if got := logLines(logs.String()); len(got) != len(want) || !strings.Contains(got[0], want[0]) || !strings.Contains(got[1], want[1]) {
		t.Errorf("logs =\n%s\nwant one line with each of %q", logs.String(), want)
	}
}

func TestAnsweringHostIsNotUnreachable(t *testing.T) {
	tests := []struct {
		name  string
		reply reply
	}{
		{name: "server error", reply: status(http.StatusInternalServerError)},
		{name: "not found", reply: status(http.StatusNotFound)},
		{name: "unauthorized", reply: status(http.StatusUnauthorized)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startServer(t, tt.reply)
			var logs bytes.Buffer
			cfg := testConfig(&fakeClock{})
			cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))

			_, err := httpclient.New(cfg).Get(t.Context(), httpclient.Request{URL: server.URL})

			if err == nil || errors.Is(err, domain.ErrTimeout) {
				t.Fatalf("Get error = %v, want the status class", err)
			}
			if logs.Len() != 0 {
				t.Errorf("logs =\n%s\nwant none for a host that answers", logs.String())
			}
		})
	}
}

func TestCancelledRequestDoesNotMarkHostUnreachable(t *testing.T) {
	server := startServer(t, reply{hang: true})
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	var logs bytes.Buffer
	cfg := testConfig(&fakeClock{})
	cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))

	_, err := httpclient.New(cfg).Get(ctx, httpclient.Request{URL: server.URL})

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get error = %v, want the caller's deadline", err)
	}
	if logs.Len() != 0 {
		t.Errorf("logs =\n%s\nwant none for a request the caller gave up", logs.String())
	}
}

func hostOf(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", raw, err)
	}
	return parsed.Host
}

func logLines(logs string) []string {
	return strings.FieldsFunc(logs, func(r rune) bool { return r == '\n' })
}
