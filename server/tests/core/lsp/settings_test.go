package lsp_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

const settingsProblemPrefix = "Dependency Guard settings not applied, defaults kept: "

var prereleaseRegistry = fakeRegistry{versions: map[string][]string{"react": {"18.2.0", "18.3.1", "19.0.0", "19.1.0-rc.1"}}}

func TestUpdatesTurnedOff(t *testing.T) {
	s, uri := openConfigured(t, map[string]any{"updates": map[string]any{"enabled": false}},
		testRegistry, knownVulnerabilities{installedReact: {reactXSS}}, lockedManifest)

	if got, want := hintLabels(s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))), []string{"⚠ HIGH → 18.3.1"}; !slices.Equal(got, want) {
		t.Errorf("hint labels = %q, want only the vulnerability %q", got, want)
	}
	if got, want := actionTitles(s.codeActions(t, uri, rangeOf(0, 0, 4, 1), nil)), []string{"Update react to 18.3.1 (nearest unaffected)"}; !slices.Equal(got, want) {
		t.Errorf("code actions = %q, want only the vulnerability fix %q", got, want)
	}
	if got, _ := s.hover(t, uri, 2, 6); !strings.Contains(got.Contents.Value, "Latest version: 19.0.0") {
		t.Errorf("hover = %q, want it to keep the latest version", got.Contents.Value)
	}
}

func TestVulnerabilitiesTurnedOff(t *testing.T) {
	vulns := countingVulnerabilities{knownVulnerabilities: knownVulnerabilities{installedReact: {reactXSS}}, calls: &atomic.Int32{}}
	s, uri := openConfigured(t, map[string]any{"vulnerabilities": map[string]any{"enabled": false}}, testRegistry, vulns, lockedManifest)

	if got := lastDiagnostics(t, s).Diagnostics; len(got) != 0 {
		t.Errorf("diagnostics = %+v, want none", got)
	}
	if got, want := hintLabels(s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))), []string{"↑ 18.3.1 · 19.0.0"}; !slices.Equal(got, want) {
		t.Errorf("hint labels = %q, want only the update %q", got, want)
	}
	if got, _ := s.hover(t, uri, 2, 6); strings.Contains(got.Contents.Value, "Vulnerabilities") {
		t.Errorf("hover = %q, want no vulnerabilities", got.Contents.Value)
	}
	if n := vulns.calls.Load(); n != 0 {
		t.Errorf("vulnerability source asked %d times, want never", n)
	}
}

func TestVulnerabilityDiagnosticLevel(t *testing.T) {
	tests := []struct {
		level        string
		wantSeverity int
	}{
		{level: "error", wantSeverity: 1},
		{level: "warning", wantSeverity: 2},
		{level: "info", wantSeverity: 3},
		{level: "hint", wantSeverity: 4},
		{level: "off", wantSeverity: 0},
	}

	for _, tt := range tests {
		t.Run(tt.level, func(t *testing.T) {
			s, uri := openConfigured(t, map[string]any{"vulnerabilities": map[string]any{"diagnostic": tt.level}},
				testRegistry, knownVulnerabilities{installedReact: {reactXSS}}, lockedManifest)

			diagnostics := lastDiagnostics(t, s).Diagnostics
			fix := s.codeActions(t, uri, rangeOf(2, 16, 2, 16), nil)[0]

			want := []diagnostic{}
			if tt.wantSeverity != 0 {
				want = []diagnostic{{Range: reactSpec, Severity: tt.wantSeverity, Code: "dependency-guard/vulnerable", Source: "dependency-guard",
					Message: "Installed version 18.2.0 is affected by GHSA-aaaa-bbbb-cccc (high): Cross-site scripting in hydration. Nearest unaffected version: 18.3.1"}}
			}
			if !reflect.DeepEqual(diagnostics, want) {
				t.Errorf("diagnostics = %+v\nwant %+v", diagnostics, want)
			}
			if !reflect.DeepEqual(nonNil(fix.Diagnostics), want) || !fix.IsPreferred {
				t.Errorf("fix %q names %+v, preferred %v; want %+v, preferred", fix.Title, fix.Diagnostics, fix.IsPreferred, want)
			}
			if got := hintLabels(s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))); len(got) == 0 || got[0] != "⚠ HIGH → 18.3.1" {
				t.Errorf("hint labels = %q, want the vulnerability hint at any level", got)
			}
		})
	}
}

func TestOutdatedDiagnostic(t *testing.T) {
	outdatedReact := diagnostic{
		Range: reactSpec, Severity: 2, Code: "dependency-guard/outdated", Source: "dependency-guard",
		Message: "Newer version 19.0.0 is available; latest in the current major is 18.3.1; ^18.2.0 allows up to 18.3.1",
	}
	tests := []struct {
		name     string
		settings map[string]any
		want     []diagnostic
	}{
		{name: "off by default", settings: map[string]any{}, want: []diagnostic{}},
		{name: "turned on", settings: map[string]any{"diagnostic": "warning"}, want: []diagnostic{outdatedReact}},
		{name: "updates turned off", settings: map[string]any{"diagnostic": "warning", "enabled": false}, want: []diagnostic{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, uri := openConfigured(t, map[string]any{"updates": tt.settings}, testRegistry, knownVulnerabilities{}, lockedManifest)

			if got := lastDiagnostics(t, s).Diagnostics; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("diagnostics = %+v\nwant %+v", got, tt.want)
			}
			for _, action := range s.codeActions(t, uri, rangeOf(2, 16, 2, 16), nil) {
				want := []diagnostic{}
				if strings.HasSuffix(action.Title, "(latest stable)") {
					want = tt.want
				}
				if got := nonNil(action.Diagnostics); !reflect.DeepEqual(got, want) {
					t.Errorf("action %q names %+v, want %+v", action.Title, got, want)
				}
			}
		})
	}
}

func TestPrereleases(t *testing.T) {
	tests := []struct {
		name         string
		settings     map[string]any
		manifest     string
		wantLabel    string
		wantTooltip  string
		wantAction   string
		wantHoverHas string
	}{
		{
			name:        "hidden by default",
			settings:    map[string]any{},
			manifest:    lockedManifest,
			wantLabel:   "↑ 18.3.1 · 19.0.0",
			wantTooltip: "Newer version 19.0.0 is available; latest in the current major is 18.3.1; ^18.2.0 allows up to 18.3.1",
		},
		{
			name:         "after the stable versions",
			settings:     map[string]any{"updates": map[string]any{"prereleases": true}},
			manifest:     lockedManifest,
			wantLabel:    "↑ 18.3.1 · 19.0.0 · 19.1.0-rc.1",
			wantTooltip:  "Newer version 19.0.0 is available; latest in the current major is 18.3.1; latest pre-release is 19.1.0-rc.1; ^18.2.0 allows up to 18.3.1",
			wantAction:   "Update react to 19.1.0-rc.1 (latest pre-release)",
			wantHoverHas: "Latest pre-release: 19.1.0-rc.1",
		},
		{
			name:         "only a pre-release is newer",
			settings:     map[string]any{"updates": map[string]any{"prereleases": true}},
			manifest:     strings.Replace(lockedManifest, "^18.2.0", "^19.0.0", 1),
			wantLabel:    "↑ 19.1.0-rc.1",
			wantTooltip:  "Newer pre-release 19.1.0-rc.1 is available; ^19.0.0 allows up to 19.0.0",
			wantAction:   "Update react to 19.1.0-rc.1 (latest pre-release)",
			wantHoverHas: "Latest pre-release: 19.1.0-rc.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, uri := openConfigured(t, tt.settings, prereleaseRegistry, knownVulnerabilities{}, tt.manifest)

			hints := s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))
			actions := actionTitles(s.codeActions(t, uri, rangeOf(2, 16, 2, 16), nil))
			hover, _ := s.hover(t, uri, 2, 6)

			if len(hints) != 1 || hints[0].Label[0].Value != tt.wantLabel || hints[0].Label[0].Tooltip != tt.wantTooltip {
				t.Errorf("hints = %+v\nwant one labelled %q with tooltip %q", hints, tt.wantLabel, tt.wantTooltip)
			}
			offersPrerelease := slices.ContainsFunc(actions, func(title string) bool { return strings.HasSuffix(title, "(latest pre-release)") })
			if tt.wantAction == "" && offersPrerelease || tt.wantAction != "" && !slices.Contains(actions, tt.wantAction) {
				t.Errorf("code actions = %q, want pre-release action %q", actions, tt.wantAction)
			}
			showsPrerelease := strings.Contains(hover.Contents.Value, "pre-release")
			if tt.wantHoverHas == "" && showsPrerelease || tt.wantHoverHas != "" && !strings.Contains(hover.Contents.Value, tt.wantHoverHas) {
				t.Errorf("hover = %q, want pre-release line %q", hover.Contents.Value, tt.wantHoverHas)
			}
		})
	}
}

func TestSettingsChangeReachesOpenDocuments(t *testing.T) {
	s, uri := openVulnerable(t, knownVulnerabilities{installedReact: {reactXSS}}, vulnerableLock)
	if got := hintLabels(s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))); len(got) != 2 {
		t.Fatalf("hint labels = %q, want the vulnerability and the update before the change", got)
	}

	s.mustNotify(t, "workspace/didChangeConfiguration", map[string]any{"settings": map[string]any{
		"updates":         map[string]any{"enabled": false},
		"vulnerabilities": map[string]any{"diagnostic": "warning"},
	}})
	s.waitRefresh(t)

	if got, want := hintLabels(s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))), []string{"⚠ HIGH → 18.3.1"}; !slices.Equal(got, want) {
		t.Errorf("hint labels = %q, want %q", got, want)
	}
	if got := lastDiagnostics(t, s).Diagnostics; len(got) != 1 || got[0].Severity != 2 {
		t.Errorf("diagnostics = %+v, want one warning", got)
	}
}

func TestSameSettingsAnalyzeNothingAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startSessionWithClock(t, immediateVersionChecks{})
		s.mustCall(t, "initialize", lspclient.InitializeParams())
		s.mustNotify(t, "textDocument/didOpen", didOpen(outdatedURI, 1, outdatedManifest).params)
		published := func(settings map[string]any) []publishedDiagnostics {
			t.Helper()
			if settings != nil {
				s.mustNotify(t, "workspace/didChangeConfiguration", map[string]any{"settings": settings})
			}
			synctest.Wait()
			s.waitProcessed(t)
			found := []publishedDiagnostics{}
			for _, msg := range s.client.TakeNotifications("textDocument/publishDiagnostics") {
				found = append(found, decodeDiagnostics(t, msg))
			}
			return found
		}

		opened := published(nil)
		same := published(map[string]any{"updates": map[string]any{"enabled": true}, "vulnerabilities": nil})
		changed := published(map[string]any{"updates": map[string]any{"diagnostic": "hint"}})

		if len(opened) != 1 {
			t.Errorf("published %d times after opening, want once", len(opened))
		}
		if len(same) != 0 {
			t.Errorf("published %+v after settings equal to the defaults, want nothing", same)
		}
		if len(changed) != 1 || len(changed[0].Diagnostics) != 3 || changed[0].Diagnostics[0].Severity != 4 {
			t.Errorf("published %+v after turning outdated diagnostics on, want three hints once", changed)
		}
	})
}

func TestInvalidSettingsWarnOnce(t *testing.T) {
	s := startSession(t)
	s.mustCall(t, "initialize", lspclient.InitializeParams())
	invalid := map[string]any{"updates": map[string]any{"diagnostic": "warn"}, "vulnerabilities": map[string]any{"enabled": false}}
	warnings := func(settings any) []shownMessage {
		t.Helper()
		s.mustNotify(t, "workspace/didChangeConfiguration", map[string]any{"settings": settings})
		s.waitProcessed(t)
		shown := []shownMessage{}
		for _, msg := range s.client.TakeNotifications("window/showMessage") {
			var params shownMessage
			if err := json.Unmarshal(msg.Params, &params); err != nil {
				t.Fatalf("decode showMessage %s: %v", msg.Params, err)
			}
			shown = append(shown, params)
		}
		return shown
	}

	first := warnings(invalid)
	repeated := warnings(invalid)
	valid := warnings(map[string]any{})
	again := warnings(invalid)

	want := []shownMessage{{
		Type:    2,
		Message: settingsProblemPrefix + `updates.diagnostic: invalid value "warn", want one of "off", "hint", "info", "warning", "error"`,
	}}
	if !reflect.DeepEqual(first, want) {
		t.Errorf("first warnings = %+v\nwant %+v", first, want)
	}
	if len(repeated) != 0 || len(valid) != 0 {
		t.Errorf("warnings for the same settings = %+v, for valid ones = %+v, want none", repeated, valid)
	}
	if !reflect.DeepEqual(again, want) {
		t.Errorf("warnings when the problem comes back = %+v\nwant %+v", again, want)
	}
}

func TestSeveralProblemsInOneWarning(t *testing.T) {
	s := startSession(t)
	s.mustCall(t, "initialize", lspclient.InitializeParams())

	s.mustNotify(t, "workspace/didChangeConfiguration", map[string]any{"settings": map[string]any{"color": "red", "updates": 1}})
	s.waitProcessed(t)

	shown := s.client.TakeNotifications("window/showMessage")
	want := settingsProblemPrefix + "color: unknown setting; updates: invalid value 1, want an object"
	if len(shown) != 1 || !strings.Contains(string(shown[0].Params), want) {
		t.Errorf("warnings = %v, want one with %q", shown, want)
	}
}

func openConfigured(t *testing.T, settings any, registry domain.Registry, vulns domain.VulnerabilitySource, manifest string) (*session, string) {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "package-lock.json"), vulnerableLock)
	uri := manifestURI(dir)
	s := startSessionWith(t, sessionOptions{lookups: immediateVersionChecks{}, registry: registry, vulnerabilities: vulns})
	s.mustCall(t, "initialize", refreshingClient())
	s.mustNotify(t, "workspace/didChangeConfiguration", map[string]any{"settings": settings})
	s.mustNotify(t, "textDocument/didOpen", didOpen(uri, 1, manifest).params)
	s.waitRefresh(t)
	return s, uri
}

func (v countingVulnerabilities) FetchVulnerabilities(
	ctx context.Context, packages []domain.PackageVersion,
) (map[domain.PackageVersion]domain.VulnerabilityReport, error) {
	v.calls.Add(1)
	return v.knownVulnerabilities.FetchVulnerabilities(ctx, packages)
}

func hintLabels(hints []inlayHint) []string {
	labels := []string{}
	for _, hint := range hints {
		labels = append(labels, hint.Label[0].Value)
	}
	return labels
}

func actionTitles(actions []codeAction) []string {
	titles := []string{}
	for _, action := range actions {
		titles = append(titles, action.Title)
	}
	return titles
}

func nonNil(diagnostics []diagnostic) []diagnostic {
	if diagnostics == nil {
		return []diagnostic{}
	}
	return diagnostics
}
