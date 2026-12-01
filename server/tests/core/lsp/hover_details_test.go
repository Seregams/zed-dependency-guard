package lsp_test

import (
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/lsp"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/golden"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

func TestHoverShowsEverythingInOneWindow(t *testing.T) {
	s := openLookedUp(t, outdatedManifest)

	tests := []struct {
		name string
		line int
	}{
		{name: "new major out of reach", line: 2},
		{name: "up to date", line: 3},
		{name: "unknown package", line: 4},
		{name: "alias", line: 5},
		{name: "no published version matches", line: 6},
		{name: "only a newer major published", line: 7},
		{name: "tag", line: 8},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := s.hover(t, outdatedURI, tt.line, 6)
			if !ok {
				t.Fatalf("hover on line %d = null", tt.line)
			}

			golden.AssertText(t, filepath.Join(hoverGoldens, tt.name+".md"), got.Contents.Value+"\n")
		})
	}
}

func TestHoverBeforeLookup(t *testing.T) {
	s := startSession(t)
	s.mustCall(t, "initialize", lspclient.InitializeParams())
	s.mustNotify(t, "textDocument/didOpen", didOpen(outdatedURI, 1, outdatedManifest).params)

	got, ok := s.hover(t, outdatedURI, 2, 6)
	if !ok {
		t.Fatal("hover = null")
	}

	golden.AssertText(t, filepath.Join(hoverGoldens, "before lookup.md"), got.Contents.Value+"\n")
}

func TestHoverWithoutLateDetails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startSessionWith(t, sessionOptions{lookups: immediateVersionChecks{}, registry: slowDetails{testRegistry}})
		s.mustCall(t, "initialize", refreshingClient())
		s.mustNotify(t, "textDocument/didOpen", didOpen(outdatedURI, 1, outdatedManifest).params)
		s.waitRefresh(t)
		start := time.Now()

		got, ok := s.hover(t, outdatedURI, 2, 6)
		if !ok {
			t.Fatal("hover = null")
		}

		if waited := time.Since(start); waited != time.Second {
			t.Errorf("hover waited %v for details, want 1s", waited)
		}
		golden.AssertText(t, filepath.Join(hoverGoldens, "details too late.md"), got.Contents.Value+"\n")
	})
}

func TestHoverDoesNotHoldUpOtherMessages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startSessionWith(t, sessionOptions{lookups: noVersionChecks{}, registry: slowDetails{testRegistry}})
		s.mustCall(t, "initialize", lspclient.InitializeParams())
		s.mustNotify(t, "textDocument/didOpen", didOpen(outdatedURI, 1, outdatedManifest).params)
		start := time.Now()

		hoverID := s.mustSend(t, "textDocument/hover", hoverParams(outdatedURI, 2, 6))
		s.waitProcessed(t)

		if waited := time.Since(start); waited != 0 {
			t.Errorf("a request behind the hover waited %v", waited)
		}
		if resp := s.mustWaitResponse(t, hoverID); resp.Error != nil {
			t.Errorf("hover error = %+v", resp.Error)
		}
	})
}

func TestHoverCancelledWhileWaitingForDetails(t *testing.T) {
	s := startSessionWith(t, sessionOptions{lookups: noVersionChecks{}, registry: slowDetails{testRegistry}})
	s.mustCall(t, "initialize", lspclient.InitializeParams())
	s.mustNotify(t, "textDocument/didOpen", didOpen(outdatedURI, 1, outdatedManifest).params)

	hoverID := s.mustSend(t, "textDocument/hover", hoverParams(outdatedURI, 2, 6))
	s.waitProcessed(t)
	s.mustNotify(t, "$/cancelRequest", map[string]any{"id": hoverID})

	if resp := s.mustWaitResponse(t, hoverID); resp.Error == nil || resp.Error.Code != codeRequestCancelled {
		t.Errorf("hover response = %s (error %+v), want RequestCancelled", resp.Result, resp.Error)
	}
}

func TestTimeAgo(t *testing.T) {
	tests := []struct {
		elapsed time.Duration
		want    string
	}{
		{elapsed: -time.Hour, want: "just now"},
		{elapsed: 0, want: "just now"},
		{elapsed: 59 * time.Second, want: "just now"},
		{elapsed: time.Minute, want: "1 minute ago"},
		{elapsed: 59 * time.Minute, want: "59 minutes ago"},
		{elapsed: time.Hour, want: "1 hour ago"},
		{elapsed: 23*time.Hour + 59*time.Minute, want: "23 hours ago"},
		{elapsed: 24 * time.Hour, want: "1 day ago"},
		{elapsed: 29 * 24 * time.Hour, want: "29 days ago"},
		{elapsed: 30 * 24 * time.Hour, want: "1 month ago"},
		{elapsed: 364 * 24 * time.Hour, want: "12 months ago"},
		{elapsed: 365 * 24 * time.Hour, want: "1 year ago"},
		{elapsed: 800 * 24 * time.Hour, want: "2 years ago"},
	}

	for _, tt := range tests {
		t.Run(tt.want+" "+tt.elapsed.String(), func(t *testing.T) {
			if got := lsp.TimeAgo(testNow.Add(-tt.elapsed), testNow); got != tt.want {
				t.Errorf("TimeAgo(-%v) = %q, want %q", tt.elapsed, got, tt.want)
			}
		})
	}
}

func hoverParams(uri string, line, character int) map[string]any {
	return map[string]any{
		"textDocument": map[string]any{"uri": uri},
		"position":     map[string]any{"line": line, "character": character},
	}
}
