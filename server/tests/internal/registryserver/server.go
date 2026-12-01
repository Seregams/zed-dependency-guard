package registryserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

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

func (s *Server) OnlyRequest(t *testing.T) Request {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) != 1 {
		t.Fatalf("registry got %d requests, want 1", len(s.requests))
	}
	return s.requests[0]
}
