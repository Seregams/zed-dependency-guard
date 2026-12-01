package lsp_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Seregams/zed-dependency-guard/server/tests/internal/golden"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

func TestCodeActionsGolden(t *testing.T) {
	inputs, err := filepath.Glob(filepath.Join(codeActionFixtures, "*"+fixtureSuffix))
	if err != nil || len(inputs) == 0 {
		t.Fatalf("find fixtures: %v (found %d)", err, len(inputs))
	}

	for _, input := range inputs {
		name := strings.TrimSuffix(filepath.Base(input), fixtureSuffix)
		t.Run(name, func(t *testing.T) {
			text := readText(t, input)
			s := openLookedUp(t, text)

			actions := s.codeActions(t, outdatedURI, wholeDocument(text), nil)

			golden.AssertText(t, filepath.Join(codeActionFixtures, name+actionsSuffix), renderActions(t, outdatedURI, text, actions))
		})
	}
}

func TestCodeActionsForRequestedRange(t *testing.T) {
	s := openLookedUp(t, readText(t, filepath.Join(codeActionFixtures, "operators"+fixtureSuffix)))

	tests := []struct {
		name      string
		requested textRange
		want      []string
	}{
		{
			name:      "cursor inside the spec",
			requested: rangeOf(2, 16, 2, 16),
			want:      []string{"Update react to 18.3.1 (latest compatible)", "Update react to 19.0.0 (latest stable)"},
		},
		{name: "cursor on the opening quote of the name", requested: rangeOf(3, 4, 3, 4), want: []string{"Update vue to 3.5.13 (latest stable)"}},
		{name: "cursor after the closing quote of the spec", requested: rangeOf(3, 19, 3, 19), want: []string{"Update vue to 3.5.13 (latest stable)"}},
		{name: "cursor past the declaration", requested: rangeOf(3, 20, 3, 20), want: []string{}},
		{name: "cursor on a section key", requested: rangeOf(1, 5, 1, 5), want: []string{}},
		{
			name:      "selection over two declarations",
			requested: rangeOf(3, 10, 4, 10),
			want:      []string{"Update vue to 3.5.13 (latest stable)", "Update lodash to 4.17.21 (latest compatible)"},
		},
		{name: "range outside the document", requested: rangeOf(40, 0, 41, 0), want: []string{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := titles(s.codeActions(t, outdatedURI, tt.requested, nil)); !slices.Equal(got, tt.want) {
				t.Errorf("code actions = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCodeActionsRespectRequestedKinds(t *testing.T) {
	s := openLookedUp(t, readText(t, filepath.Join(codeActionFixtures, "operators"+fixtureSuffix)))

	tests := []struct {
		name string
		only []string
		want int
	}{
		{name: "any kind", only: nil, want: 2},
		{name: "quick fixes", only: []string{"quickfix"}, want: 2},
		{name: "empty kind", only: []string{""}, want: 2},
		{name: "quick fixes among others", only: []string{"refactor", "quickfix"}, want: 2},
		{name: "refactorings only", only: []string{"refactor"}, want: 0},
		{name: "source actions only", only: []string{"source.organizeImports"}, want: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.codeActions(t, outdatedURI, rangeOf(2, 16, 2, 16), tt.only); len(got) != tt.want {
				t.Errorf("got %d code actions %q, want %d", len(got), titles(got), tt.want)
			}
		})
	}
}

func TestCodeActionsAreQuickFixes(t *testing.T) {
	s := openLookedUp(t, readText(t, filepath.Join(codeActionFixtures, "operators"+fixtureSuffix)))

	actions := s.codeActions(t, outdatedURI, rangeOf(2, 16, 2, 16), nil)

	if len(actions) != 2 {
		t.Fatalf("code actions = %q, want compatible and stable", titles(actions))
	}
	for _, action := range actions {
		if action.Kind != "quickfix" {
			t.Errorf("%q kind = %q, want quickfix", action.Title, action.Kind)
		}
	}
}

func TestCodeActionsWithoutLookup(t *testing.T) {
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

			resp := s.mustCall(t, "textDocument/codeAction", codeActionParams(outdatedURI, rangeOf(2, 16, 2, 16), nil))

			if string(resp.Result) != "[]" {
				t.Errorf("code actions = %s, want []", resp.Result)
			}
		})
	}
}

func TestCodeActionInvalidParams(t *testing.T) {
	s := startSession(t)
	s.mustCall(t, "initialize", lspclient.InitializeParams())

	resp, err := s.client.Call("textDocument/codeAction", map[string]any{"textDocument": "not an object"})
	if err != nil {
		t.Fatalf("code action request: %v", err)
	}

	if resp.Error == nil || resp.Error.Code != codeInvalidParams {
		t.Errorf("response = %+v, want invalid params error", resp)
	}
}

func (s *session) codeActions(t *testing.T, uri string, r textRange, only []string) []codeAction {
	t.Helper()
	resp := s.mustCall(t, "textDocument/codeAction", codeActionParams(uri, r, only))
	actions := []codeAction{}
	if err := json.Unmarshal(resp.Result, &actions); err != nil {
		t.Fatalf("decode code actions %s: %v", resp.Result, err)
	}
	return actions
}

func codeActionParams(uri string, r textRange, only []string) map[string]any {
	context := map[string]any{"diagnostics": []any{}}
	if only != nil {
		context["only"] = only
	}
	return map[string]any{"textDocument": map[string]any{"uri": uri}, "range": r, "context": context}
}

func renderActions(t *testing.T, uri, text string, actions []codeAction) string {
	t.Helper()
	if len(actions) == 0 {
		return "(no actions)\n"
	}
	var out strings.Builder
	for _, action := range actions {
		out.WriteString("### " + action.Title + "\n")
		if action.Command != nil {
			out.WriteString("command " + action.Command.Command + " " + strings.Join(action.Command.Arguments, " ") + "\n\n")
			continue
		}
		out.WriteString(applyEdits(t, uri, text, action.Edit) + "\n")
	}
	return out.String()
}

func applyEdits(t *testing.T, uri, text string, edit workspaceEdit) string {
	t.Helper()
	edits := edit.Changes[uri]
	if len(edit.Changes) != 1 || len(edits) != 1 {
		t.Fatalf("edit changes %+v, want one edit of %s", edit.Changes, uri)
	}
	start, end := byteOffset(text, edits[0].Range.Start), byteOffset(text, edits[0].Range.End)
	return text[:start] + edits[0].NewText + text[end:]
}

func byteOffset(text string, pos textPosition) int {
	offset := 0
	for range pos.Line {
		offset += strings.IndexByte(text[offset:], '\n') + 1
	}
	for units := 0; units < pos.Character; {
		r, size := utf8.DecodeRuneInString(text[offset:])
		units += utf16.RuneLen(r)
		offset += size
	}
	return offset
}

func wholeDocument(text string) textRange {
	return rangeOf(0, 0, strings.Count(text, "\n"), 0)
}

func titles(actions []codeAction) []string {
	found := []string{}
	for _, action := range actions {
		found = append(found, action.Title)
	}
	return found
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return string(data)
}
