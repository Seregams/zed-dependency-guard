package lsp_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/tests/internal/golden"
)

func TestIgnoredPackageGetsNoUpdates(t *testing.T) {
	s, uri := openConfigured(t, map[string]any{
		"updates": map[string]any{
			"diagnostic": "warning",
			"ignore":     []any{map[string]any{"package": "react", "reason": "Stays on 18 for the *router*", "until": "2026-12-31"}},
		},
	}, testRegistry, knownVulnerabilities{installedReact: {reactXSS}}, lockedManifest)

	if got, want := hintLabels(s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))), []string{"⚠ HIGH → 18.3.1"}; !slices.Equal(got, want) {
		t.Errorf("hint labels = %q, want only the vulnerability %q", got, want)
	}
	if got, want := actionTitles(s.codeActions(t, uri, rangeOf(0, 0, 4, 1), nil)), []string{"Update react to 18.3.1 (nearest unaffected)"}; !slices.Equal(got, want) {
		t.Errorf("code actions = %q, want only the vulnerability fix %q", got, want)
	}
	diagnostics := lastDiagnostics(t, s).Diagnostics
	if len(diagnostics) != 1 || diagnostics[0].Code != "dependency-guard/vulnerable" {
		t.Errorf("diagnostics = %+v, want only the vulnerability", diagnostics)
	}
	hover, _ := s.hover(t, uri, 2, 6)
	if want := "Updates ignored until 2026-12-31: Stays on 18 for the \\*router\\*"; !strings.Contains(hover.Contents.Value, want) {
		t.Errorf("hover = %q, want it to contain %q", hover.Contents.Value, want)
	}
}

func TestPackageIgnoreMatching(t *testing.T) {
	tests := []struct {
		name   string
		ignore map[string]any
		want   []string
	}{
		{name: "declared name", ignore: map[string]any{"package": "lodash-v3"}, want: []string{"↑ 18.3.1 · 19.0.0", "↑ 2.0.0"}},
		{name: "registry name behind an alias", ignore: map[string]any{"package": "lodash"}, want: []string{"↑ 18.3.1 · 19.0.0", "↑ 2.0.0"}},
		{name: "expired", ignore: map[string]any{"package": "lodash", "until": "2026-10-25"}, want: []string{"↑ 18.3.1 · 19.0.0", "↑ 3.10.1 · 4.17.21", "↑ 2.0.0"}},
		{name: "another package", ignore: map[string]any{"package": "lodash-v4"}, want: []string{"↑ 18.3.1 · 19.0.0", "↑ 3.10.1 · 4.17.21", "↑ 2.0.0"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, uri := openConfigured(t, map[string]any{"updates": map[string]any{"ignore": []any{tt.ignore}}},
				testRegistry, knownVulnerabilities{}, outdatedManifest)

			if got := hintLabels(s.inlayHints(t, uri, rangeOf(0, 0, 10, 1))); !slices.Equal(got, tt.want) {
				t.Errorf("hint labels = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIgnoredVulnerability(t *testing.T) {
	s, uri := openConfigured(t, map[string]any{"vulnerabilities": map[string]any{"ignore": []any{
		map[string]any{"id": "CVE-2026-1001", "reason": "Not reachable: no server rendering", "until": "2026-12-31"},
	}}}, testRegistry, knownVulnerabilities{installedReact: {reactXSS}}, lockedManifest)

	if got := lastDiagnostics(t, s).Diagnostics; len(got) != 0 {
		t.Errorf("diagnostics = %+v, want none", got)
	}
	if got, want := hintLabels(s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))), []string{"↑ 18.3.1 · 19.0.0"}; !slices.Equal(got, want) {
		t.Errorf("hint labels = %q, want only the update %q", got, want)
	}
	if got := actionTitles(s.codeActions(t, uri, rangeOf(0, 0, 4, 1), nil)); slices.Contains(got, "Update react to 18.3.1 (nearest unaffected)") {
		t.Errorf("code actions = %q, want no vulnerability fix", got)
	}
}

func TestHoverShowsIgnoredVulnerabilities(t *testing.T) {
	ignores := []any{
		map[string]any{"id": "GHSA-dddd-eeee-ffff", "reason": "Props come from our own code", "until": "2026-12-31"},
		map[string]any{"id": "mal-2026-1"},
	}
	s, uri := openConfigured(t, map[string]any{"vulnerabilities": map[string]any{"ignore": ignores}},
		testRegistry, knownVulnerabilities{installedReact: {reactMalware, reactXSS, reactPollution}}, lockedManifest)

	got, ok := s.hover(t, uri, 2, 6)
	if !ok {
		t.Fatal("hover = null")
	}
	diagnostics := lastDiagnostics(t, s).Diagnostics

	golden.AssertText(t, filepath.Join(hoverGoldens, "ignored vulnerabilities.md"), got.Contents.Value+"\n")
	if len(diagnostics) != 1 || !strings.Contains(diagnostics[0].Message, "GHSA-aaaa-bbbb-cccc (high)") {
		t.Errorf("diagnostics = %+v, want one about the vulnerability left", diagnostics)
	}
}
