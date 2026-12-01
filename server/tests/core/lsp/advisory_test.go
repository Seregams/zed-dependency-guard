package lsp_test

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/tests/internal/golden"
)

func TestVulnerableDependencyCodeActionsGolden(t *testing.T) {
	vulns := knownVulnerabilities{installedReact: {reactXSS, reactPollution}}
	s, uri := openVulnerableManifest(t, vulns, vulnerableLock, lockedManifest, advisoryClient())

	actions := s.codeActions(t, uri, wholeDocument(lockedManifest), nil)

	golden.AssertText(t, filepath.Join(codeActionFixtures, "vulnerable"+actionsSuffix), renderActions(t, uri, lockedManifest, actions))
}

func TestNearestSafeVersionFixesTheDiagnostic(t *testing.T) {
	s, uri := openVulnerableManifest(t, knownVulnerabilities{installedReact: {reactXSS}}, vulnerableLock, lockedManifest, advisoryClient())
	published := lastDiagnostics(t, s).Diagnostics

	actions := s.codeActions(t, uri, rangeOf(2, 16, 2, 16), nil)

	if len(actions) == 0 || actions[0].Title != "Update react to 18.3.1 (nearest unaffected)" {
		t.Fatalf("code actions = %q, want the nearest unaffected version first", titles(actions))
	}
	fix := actions[0]
	if fix.Kind != "quickfix" || !fix.IsPreferred || !reflect.DeepEqual(fix.Diagnostics, published) {
		t.Errorf("fix = kind %q, preferred %v, diagnostics %+v; want a preferred quick fix of %+v", fix.Kind, fix.IsPreferred, fix.Diagnostics, published)
	}
}

func TestVulnerableDependencyCodeActions(t *testing.T) {
	openXSS := "Open advisory GHSA-aaaa-bbbb-cccc (high)"
	tests := []struct {
		name     string
		manifest string
		client   map[string]any
		only     []string
		want     []string
	}{
		{
			name:     "fix, update beyond it and advisory",
			manifest: lockedManifest,
			client:   advisoryClient(),
			want:     []string{"Update react to 18.3.1 (nearest unaffected)", "Update react to 19.0.0 (latest stable)", openXSS},
		},
		{
			name:     "requirement already written with the nearest version",
			manifest: strings.Replace(lockedManifest, "^18.2.0", "^18.3.1", 1),
			client:   advisoryClient(),
			want:     []string{"Update react to 19.0.0 (latest stable)", openXSS},
		},
		{
			name:     "requirement whose version cannot be edited",
			manifest: strings.Replace(lockedManifest, "^18.2.0", ">=18 <20", 1),
			client:   advisoryClient(),
			want:     []string{openXSS},
		},
		{
			name:     "quick fixes only",
			manifest: lockedManifest,
			client:   advisoryClient(),
			only:     []string{"quickfix"},
			want:     []string{"Update react to 18.3.1 (nearest unaffected)", "Update react to 19.0.0 (latest stable)"},
		},
		{
			name:     "client that cannot open web pages",
			manifest: lockedManifest,
			client:   refreshingClient(),
			want:     []string{"Update react to 18.3.1 (nearest unaffected)", "Update react to 19.0.0 (latest stable)"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, uri := openVulnerableManifest(t, knownVulnerabilities{installedReact: {reactXSS}}, vulnerableLock, tt.manifest, tt.client)

			if got := titles(s.codeActions(t, uri, wholeDocument(tt.manifest), tt.only)); !slices.Equal(got, tt.want) {
				t.Errorf("code actions = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAdvisoryActionsStopAtFive(t *testing.T) {
	vulns := elevenVulnerabilities()
	for i := range vulns {
		vulns[i].Page = "https://osv.dev/vulnerability/" + vulns[i].ID
	}
	vulns[3].Page = ""
	s, uri := openVulnerableManifest(t, knownVulnerabilities{installedReact: vulns}, vulnerableLock, lockedManifest, advisoryClient())

	advisories := []string{}
	for _, title := range titles(s.codeActions(t, uri, wholeDocument(lockedManifest), nil)) {
		if strings.HasPrefix(title, "Open advisory") {
			advisories = append(advisories, title)
		}
	}

	want := []string{
		"Open advisory GHSA-00 (medium)", "Open advisory GHSA-01 (medium)", "Open advisory GHSA-02 (medium)",
		"Open advisory GHSA-04 (medium)", "Open advisory GHSA-05 (medium)",
	}
	if !slices.Equal(advisories, want) {
		t.Errorf("advisory actions = %q, want %q", advisories, want)
	}
}

func TestOpenAdvisoryShowsPageInBrowser(t *testing.T) {
	s, _ := openVulnerableManifest(t, knownVulnerabilities{}, "", lockedManifest, advisoryClient())

	resp := s.mustCall(t, "workspace/executeCommand", map[string]any{
		"command":   "dependency-guard.openAdvisory",
		"arguments": []string{reactXSS.Page},
	})
	req, err := s.client.WaitRequest("window/showDocument")
	if err != nil {
		t.Fatalf("wait for showDocument: %v", err)
	}
	if err := s.client.Respond(*req.ID, map[string]any{"success": true}); err != nil {
		t.Fatalf("answer showDocument: %v", err)
	}

	if string(resp.Result) != "null" {
		t.Errorf("executeCommand result = %s, want null", resp.Result)
	}
	var params map[string]any
	if err := json.Unmarshal(req.Params, &params); err != nil {
		t.Fatalf("decode showDocument params: %v", err)
	}
	if want := map[string]any{"uri": reactXSS.Page, "external": true}; !reflect.DeepEqual(params, want) {
		t.Errorf("showDocument params = %v, want %v", params, want)
	}
}

func TestExecuteCommandRejectsInvalidRequests(t *testing.T) {
	tests := []struct {
		name      string
		command   string
		arguments []any
	}{
		{name: "unknown command", command: "dependency-guard.other", arguments: []any{reactXSS.Page}},
		{name: "no page", command: "dependency-guard.openAdvisory", arguments: []any{}},
		{name: "two pages", command: "dependency-guard.openAdvisory", arguments: []any{reactXSS.Page, reactXSS.Page}},
		{name: "page that is not a string", command: "dependency-guard.openAdvisory", arguments: []any{42}},
		{name: "local file", command: "dependency-guard.openAdvisory", arguments: []any{"file:///etc/passwd"}},
		{name: "relative address", command: "dependency-guard.openAdvisory", arguments: []any{"/vulnerability/GHSA-1"}},
		{name: "unparsable address", command: "dependency-guard.openAdvisory", arguments: []any{"https://osv.dev/%zz"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := startSession(t)
			s.mustCall(t, "initialize", advisoryClient())

			resp, err := s.client.Call("workspace/executeCommand", map[string]any{"command": tt.command, "arguments": tt.arguments})
			if err != nil {
				t.Fatalf("executeCommand: %v", err)
			}

			if resp.Error == nil || resp.Error.Code != codeInvalidParams {
				t.Errorf("executeCommand = %+v, want an invalid params error", resp)
			}
			if n := s.client.ReceivedRequests("window/showDocument"); n != 0 {
				t.Errorf("showDocument requests = %d, want none", n)
			}
		})
	}
}

func advisoryClient() map[string]any {
	params := refreshingClient()
	capabilities, _ := params["capabilities"].(map[string]any)
	capabilities["window"] = map[string]any{"showDocument": map[string]any{"support": true}}
	return params
}
