package lsp_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

const outdatedURI = "file:///project/package.json"

const outdatedManifest = `{
  "dependencies": {
    "react": "^18.2.0",
    "vue": "^3.5.0",
    "left-pad": "^1.0.0",
    "lodash-v3": "npm:lodash@^3.0.0",
    "is-odd": "^5.0.0",
    "gone": "^1.0.0",
    "next": "latest"
  }
}`

var (
	reactHint = inlayHint{
		Position: textPosition{Line: 2, Character: 22}, PaddingLeft: true, Label: []labelPart{{
			Value:   "↑ 18.3.1 · 19.0.0",
			Tooltip: "Newer version 19.0.0 is available; latest in the current major is 18.3.1; ^18.2.0 allows up to 18.3.1",
		}},
	}
	lodashHint = inlayHint{
		Position: textPosition{Line: 5, Character: 36}, PaddingLeft: true, Label: []labelPart{{
			Value:   "↑ 3.10.1 · 4.17.21",
			Tooltip: "Newer version 4.17.21 is available; latest in the current major is 3.10.1; ^3.0.0 allows up to 3.10.1",
		}},
	}
	goneHint = inlayHint{
		Position: textPosition{Line: 7, Character: 20}, PaddingLeft: true, Label: []labelPart{{
			Value:   "↑ 2.0.0",
			Tooltip: "Newer version 2.0.0 is available; no published version matches ^1.0.0",
		}},
	}
)

func TestInlayHints(t *testing.T) {
	s := openLookedUp(t, outdatedManifest)

	tests := []struct {
		name      string
		hintRange textRange
		want      []inlayHint
	}{
		{name: "whole document", hintRange: rangeOf(0, 0, 10, 1), want: []inlayHint{reactHint, lodashHint, goneHint}},
		{name: "one line", hintRange: rangeOf(2, 0, 2, 40), want: []inlayHint{reactHint}},
		{name: "range ending at the hint", hintRange: rangeOf(3, 0, 5, 36), want: []inlayHint{lodashHint}},
		{name: "range starting at the hint", hintRange: rangeOf(5, 36, 6, 0), want: []inlayHint{lodashHint}},
		{name: "range ending just before the hint", hintRange: rangeOf(3, 0, 5, 35), want: []inlayHint{}},
		{name: "range without outdated dependencies", hintRange: rangeOf(0, 0, 1, 20), want: []inlayHint{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.inlayHints(t, outdatedURI, tt.hintRange); !slices.EqualFunc(got, tt.want, sameHint) {
				t.Errorf("inlay hints = %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestInlayHintsFollowEdits(t *testing.T) {
	s := openLookedUp(t, outdatedManifest)
	updated := `{
  "dependencies": {
    "react": "^19.0.0",
    "vue": "^3.5.0",
    "left-pad": "^1.0.0",
    "lodash-v3": "npm:lodash@^3.0.0",
    "is-odd": "^5.0.0",
    "gone": "^1.0.0",
    "next": "latest"
  }
}`

	s.mustNotify(t, "textDocument/didChange", didChange(outdatedURI, 2, updated).params)
	s.waitRefresh(t)

	if got, want := s.inlayHints(t, outdatedURI, rangeOf(0, 0, 10, 1)), []inlayHint{lodashHint, goneHint}; !slices.EqualFunc(got, want, sameHint) {
		t.Errorf("inlay hints = %+v\nwant %+v", got, want)
	}
}

func TestInlayHintsSurviveBrokenJSON(t *testing.T) {
	tests := []struct {
		name   string
		broken string
		want   []inlayHint
	}{
		{
			name:   "character typed after a spec",
			broken: strings.Replace(outdatedManifest, `"react": "^18.2.0",`, `"react": "^18.2.0"x,`, 1),
			want:   []inlayHint{reactHint, lodashHint, goneHint},
		},
		{
			name:   "closing quote of a spec deleted",
			broken: strings.Replace(outdatedManifest, `"react": "^18.2.0",`, `"react": "^18.2.0,`, 1),
			want:   []inlayHint{lodashHint, goneHint},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := openLookedUp(t, outdatedManifest)

			s.mustNotify(t, "textDocument/didChange", didChange(outdatedURI, 2, tt.broken).params)

			if got := s.inlayHints(t, outdatedURI, rangeOf(0, 0, 10, 1)); !slices.EqualFunc(got, tt.want, sameHint) {
				t.Errorf("inlay hints = %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestOutdatedDependenciesGetNoDiagnostics(t *testing.T) {
	s := openLookedUp(t, outdatedManifest)
	s.mustNotify(t, "textDocument/didClose", didClose(outdatedURI).params)
	s.waitProcessed(t)

	published := s.client.TakeNotifications("textDocument/publishDiagnostics")
	if len(published) == 0 {
		t.Fatal("published no diagnostics notifications, want the empty ones of the lookup and of didClose")
	}
	for _, msg := range published {
		if got := decodeDiagnostics(t, msg).Diagnostics; len(got) != 0 {
			t.Errorf("diagnostics = %+v, want none for outdated dependencies", got)
		}
	}
}

func TestInlayHintsWithoutRefreshSupport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startSessionWithClock(t, immediateLookups{})
		s.mustCall(t, "initialize", lspclient.InitializeParams())
		s.mustNotify(t, "textDocument/didOpen", didOpen(outdatedURI, 1, outdatedManifest).params)
		synctest.Wait()

		hints := s.inlayHints(t, outdatedURI, rangeOf(0, 0, 10, 1))

		if n := s.client.ReceivedRequests("workspace/inlayHint/refresh"); n != 0 {
			t.Errorf("got %d refresh requests from a client without refresh support", n)
		}
		if want := []inlayHint{reactHint, lodashHint, goneHint}; !slices.EqualFunc(hints, want, sameHint) {
			t.Errorf("inlay hints = %+v\nwant %+v", hints, want)
		}
	})
}

func TestInlayHintsBeforeLookup(t *testing.T) {
	tests := []struct {
		name string
		open bool
	}{
		{name: "document not looked up", open: true},
		{name: "document not open", open: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := startSession(t)
			s.mustCall(t, "initialize", lspclient.InitializeParams())
			if tt.open {
				s.mustNotify(t, "textDocument/didOpen", didOpen(outdatedURI, 1, outdatedManifest).params)
			}

			resp := s.mustCall(t, "textDocument/inlayHint", inlayHintParams(outdatedURI, rangeOf(0, 0, 10, 1)))

			if string(resp.Result) != "[]" {
				t.Errorf("inlay hints = %s, want []", resp.Result)
			}
		})
	}
}

func TestInlayHintInvalidParams(t *testing.T) {
	s := startSession(t)
	s.mustCall(t, "initialize", lspclient.InitializeParams())

	resp, err := s.client.Call("textDocument/inlayHint", map[string]any{"textDocument": "not an object"})
	if err != nil {
		t.Fatalf("inlay hint request: %v", err)
	}

	if resp.Error == nil || resp.Error.Code != codeInvalidParams {
		t.Errorf("response = %+v, want invalid params error", resp)
	}
}

// openLookedUp opens text as a client that supports inlay hint refresh and returns once the server asks
// for the refresh that follows the stored registry lookup.
func openLookedUp(t *testing.T, text string) *session {
	t.Helper()
	s := startSessionWithClock(t, immediateLookups{})
	s.mustCall(t, "initialize", refreshingClient())
	s.mustNotify(t, "textDocument/didOpen", didOpen(outdatedURI, 1, text).params)
	s.waitRefresh(t)
	return s
}

func (s *session) waitRefresh(t *testing.T) {
	t.Helper()
	req, err := s.client.WaitRequest("workspace/inlayHint/refresh")
	if err != nil {
		t.Fatalf("wait for inlay hint refresh: %v", err)
	}
	if err := s.client.Respond(*req.ID, nil); err != nil {
		t.Fatalf("answer inlay hint refresh: %v", err)
	}
}

func refreshingClient() map[string]any {
	params := lspclient.InitializeParams()
	params["capabilities"] = map[string]any{"workspace": map[string]any{"inlayHint": map[string]any{"refreshSupport": true}}}
	return params
}

func inlayHintParams(uri string, r textRange) map[string]any {
	return map[string]any{"textDocument": map[string]any{"uri": uri}, "range": r}
}

func (s *session) inlayHints(t *testing.T, uri string, r textRange) []inlayHint {
	t.Helper()
	resp := s.mustCall(t, "textDocument/inlayHint", inlayHintParams(uri, r))
	hints := []inlayHint{}
	if err := json.Unmarshal(resp.Result, &hints); err != nil {
		t.Fatalf("decode inlay hints %s: %v", resp.Result, err)
	}
	return hints
}

func sameHint(a, b inlayHint) bool {
	return a.Position == b.Position && slices.Equal(a.Label, b.Label) && a.Tooltip == b.Tooltip && a.PaddingLeft == b.PaddingLeft
}
