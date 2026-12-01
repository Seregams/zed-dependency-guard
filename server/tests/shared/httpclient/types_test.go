package httpclient_test

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"time"
)

type reply struct {
	status int
	header map[string]string
	body   string
	hang   bool
}

type scriptedServer struct {
	*httptest.Server
	mu      sync.Mutex
	replies []reply
	headers []http.Header
	methods []string
	bodies  []string
}

type fakeClock struct {
	now     time.Time
	sleeps  []time.Duration
	onSleep func()
}

type delayRange struct {
	min time.Duration
	max time.Duration
}
