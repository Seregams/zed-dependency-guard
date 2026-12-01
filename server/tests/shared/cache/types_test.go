package cache_test

import (
	"sync"
	"sync/atomic"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

type source struct {
	calls   atomic.Int32
	value   string
	err     error
	release chan struct{}
}

type outcome struct {
	value string
	err   error
}
