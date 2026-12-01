package lsp_test

import (
	"path/filepath"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/tests/internal/golden"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

func TestInitializeResult(t *testing.T) {
	s := startSession(t)

	resp := s.mustCall(t, "initialize", lspclient.InitializeParams())

	golden.AssertJSON(t, filepath.Join("..", "..", "testdata", "lsp", "initialize_result.json"), resp.Result)
}

func TestShutdownReturnsNull(t *testing.T) {
	s := startSession(t)
	s.mustCall(t, "initialize", lspclient.InitializeParams())

	resp := s.mustCall(t, "shutdown", nil)

	if string(resp.Result) != "null" {
		t.Errorf("shutdown result = %s, want null", resp.Result)
	}
}

func TestNotificationBeforeInitializeIsIgnored(t *testing.T) {
	s := startSession(t)

	s.mustNotify(t, "initialized", map[string]any{})

	s.mustCall(t, "initialize", lspclient.InitializeParams())
}

func TestRequestErrors(t *testing.T) {
	tests := []struct {
		name     string
		before   []step
		request  step
		wantCode int
	}{
		{
			name:     "request before initialize",
			request:  step{method: "textDocument/hover", params: map[string]any{}},
			wantCode: codeServerNotInitialized,
		},
		{
			name:     "initialize with invalid params",
			request:  step{method: "initialize", params: "not an object"},
			wantCode: codeInvalidParams,
		},
		{
			name:     "second initialize",
			before:   []step{initializeStep()},
			request:  initializeStep(),
			wantCode: codeInvalidRequest,
		},
		{
			name:     "unknown method",
			before:   []step{initializeStep()},
			request:  step{method: "workspace/unknownMethod", params: map[string]any{}},
			wantCode: codeMethodNotFound,
		},
		{
			name:     "request after shutdown",
			before:   []step{initializeStep(), shutdownStep()},
			request:  step{method: "textDocument/hover", params: map[string]any{}},
			wantCode: codeInvalidRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := startSession(t)
			for _, st := range tt.before {
				s.mustCall(t, st.method, st.params)
			}

			resp, err := s.client.Call(tt.request.method, tt.request.params)

			if err != nil {
				t.Fatalf("call %s: %v", tt.request.method, err)
			}
			if resp.Error == nil {
				t.Fatalf("call %s succeeded with %s, want error %d", tt.request.method, resp.Result, tt.wantCode)
			}
			if resp.Error.Code != tt.wantCode {
				t.Errorf("error code = %d (%q), want %d", resp.Error.Code, resp.Error.Message, tt.wantCode)
			}
		})
	}
}

func TestExitCode(t *testing.T) {
	tests := []struct {
		name      string
		before    []step
		closeConn bool
		wantCode  int
	}{
		{name: "exit after shutdown", before: []step{initializeStep(), shutdownStep()}, wantCode: 0},
		{name: "exit without shutdown", before: []step{initializeStep()}, wantCode: 1},
		{name: "exit before initialize", wantCode: 1},
		{name: "client closes connection", before: []step{initializeStep()}, closeConn: true, wantCode: 1},
		{name: "client closes connection after shutdown", before: []step{initializeStep(), shutdownStep()}, closeConn: true, wantCode: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := startSession(t)
			for _, st := range tt.before {
				s.mustCall(t, st.method, st.params)
			}

			if tt.closeConn {
				s.conn.Close()
			} else {
				s.mustNotify(t, "exit", nil)
			}
			result := s.waitExit(t)

			if result.err != nil {
				t.Fatalf("Run returned error: %v", result.err)
			}
			if result.code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", result.code, tt.wantCode)
			}
		})
	}
}
