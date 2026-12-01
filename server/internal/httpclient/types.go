package httpclient

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

type Config struct {
	UserAgent      string
	Logger         *slog.Logger
	Clock          Clock
	AttemptTimeout time.Duration
	MaxAttempts    int
	BaseDelay      time.Duration
	MaxDelay       time.Duration
	MaxBodyBytes   int64
}

type Clock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

type Client struct {
	cfg         Config
	http        *http.Client
	mu          sync.Mutex
	unreachable map[string]bool
}

type Request struct {
	URL    string
	Header http.Header
}

type Page struct {
	Body []byte
	Next string
}

type outcome struct {
	body        []byte
	header      http.Header
	err         error
	retryable   bool
	retryAfter  time.Duration
	unreachable bool
}

type systemClock struct{}
