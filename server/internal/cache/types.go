package cache

import (
	"container/list"
	"context"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

type Config struct {
	TTL         time.Duration
	NegativeTTL time.Duration
	MaxEntries  int
	Clock       Clock
}

type Clock interface {
	Now() time.Time
}

type Fetch[V any] func(ctx context.Context) (V, error)

type Cache[V any] struct {
	cfg     Config
	mu      sync.Mutex
	entries map[string]*list.Element
	order   *list.List
	flights singleflight.Group
}

type entry[V any] struct {
	key       string
	value     V
	err       error
	expiresAt time.Time
}

type systemClock struct{}
