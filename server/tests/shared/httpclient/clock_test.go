package httpclient_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
)

func TestDefaultClock(t *testing.T) {
	clock := httpclient.DefaultConfig(testUserAgent, slog.New(slog.DiscardHandler)).Clock

	t.Run("now is the system time", func(t *testing.T) {
		if drift := time.Since(clock.Now()); drift < 0 || drift > time.Second {
			t.Errorf("Now is %v away from the system time", drift)
		}
	})

	t.Run("sleep waits for the duration", func(t *testing.T) {
		start := time.Now()
		if err := clock.Sleep(t.Context(), testTimeout); err != nil {
			t.Fatalf("Sleep error = %v", err)
		}
		if elapsed := time.Since(start); elapsed < testTimeout {
			t.Errorf("Sleep returned after %v, want at least %v", elapsed, testTimeout)
		}
	})

	t.Run("sleep returns when the context is done", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		if err := clock.Sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
			t.Errorf("Sleep error = %v, want context.Canceled", err)
		}
	})
}
