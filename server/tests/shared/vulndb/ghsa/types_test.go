package ghsa_test

import (
	"net/http"
	"net/http/httptest"
	"sync"
)

type advisoryServer struct {
	*httptest.Server
	mu        sync.Mutex
	pages     map[string]string
	status    int
	nextLink  map[string]string
	requested []*http.Request
}
