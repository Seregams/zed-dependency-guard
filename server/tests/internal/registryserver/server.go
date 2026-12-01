package registryserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Start serves body with status for every request and records each request's URI and Accept header.
func Start(t *testing.T, status int, body string) *Server {
	t.Helper()
	s := &Server{status: status, body: body}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, Request{URI: r.RequestURI, Accept: r.Header.Get("Accept")})
		s.mu.Unlock()
		w.WriteHeader(s.status)
		_, _ = w.Write([]byte(s.body))
	}))
	t.Cleanup(s.Close)
	return s
}

// OnlyRequest returns the one request the server got and fails the test when it got any other number.
func (s *Server) OnlyRequest(t *testing.T) Request {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) != 1 {
		t.Fatalf("registry got %d requests, want 1", len(s.requests))
	}
	return s.requests[0]
}
