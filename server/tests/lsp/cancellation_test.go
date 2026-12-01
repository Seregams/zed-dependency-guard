package lsp_test

import (
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/versioning"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

func TestCancelRequest(t *testing.T) {
	tests := []struct {
		name      string
		cancelID  func(hoverID int) any
		wantError bool
	}{
		{name: "queued request", cancelID: func(hoverID int) any { return hoverID }, wantError: true},
		{name: "another request", cancelID: func(hoverID int) any { return hoverID + 100 }},
		{name: "string id of no request", cancelID: func(int) any { return "no-such-request" }},
		{name: "no id", cancelID: func(int) any { return nil }},
		{name: "id of a wrong type", cancelID: func(hoverID int) any { return map[string]any{"id": hoverID} }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			const slowURI = "file:///project/slow.json"
			release := make(chan struct{})
			s := startSession(t, analysis.Ecosystem{
				Parser:          blockingParser{fileName: "slow.json", release: release},
				Registry:        testRegistry,
				Versions:        versioning.NPM(),
				Lockfiles:       noLockfiles{},
				Vulnerabilities: knownVulnerabilities{},
			})
			s.mustCall(t, "initialize", lspclient.InitializeParams())

			s.mustNotify(t, "textDocument/didOpen", didOpen(slowURI, 1, `{}`).params)
			hoverID := s.mustSend(t, "textDocument/hover", map[string]any{
				"textDocument": map[string]any{"uri": slowURI},
				"position":     map[string]any{"line": 0, "character": 0},
			})
			s.mustNotify(t, "$/cancelRequest", map[string]any{"id": tt.cancelID(hoverID)})
			s.waitPreempted(t)
			close(release)

			resp := s.mustWaitResponse(t, hoverID)
			if tt.wantError {
				if resp.Error == nil || !strings.Contains(resp.Error.Message, "cancel") {
					t.Errorf("hover response = %s (error %+v), want a cancellation error", resp.Result, resp.Error)
				}
			} else if resp.Error != nil || string(resp.Result) != "null" {
				t.Errorf("hover response = %s (error %+v), want null", resp.Result, resp.Error)
			}
			s.waitProcessed(t)
		})
	}
}
