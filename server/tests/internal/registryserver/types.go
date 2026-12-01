package registryserver

import (
	"net/http/httptest"
	"sync"
)

type Server struct {
	*httptest.Server
	status   int
	body     string
	mu       sync.Mutex
	requests []Request
}

type Request struct {
	URI    string
	Accept string
}
