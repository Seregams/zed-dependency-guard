package lsp_test

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/golden"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

const vulnerableLock = `{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/react": {"version": "18.2.0", "resolved": "https://registry.npmjs.org/react/-/react-18.2.0.tgz"}
  }
}`

var (
	installedReact = domain.PackageVersion{Package: domain.Package{Ecosystem: "npm", Name: "react"}, Version: "18.2.0"}
	reactSpec      = rangeOf(2, 13, 2, 22)
	afterReactSpec = textPosition{Line: 2, Character: 22}
	reactXSS       = domain.Vulnerability{
		ID:               "GHSA-aaaa-bbbb-cccc",
		Aliases:          []string{"CVE-2026-1001"},
		Summary:          "Cross-site scripting in hydration.",
		Severity:         domain.SeverityHigh,
		AffectedRanges:   []domain.AffectedRange{{Events: []domain.RangeEvent{introduced(""), fixed("18.3.1")}}},
		AffectedVersions: []string{"17.0.2", "18.2.0"},
		Page:             "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc",
	}
	reactPollution = domain.Vulnerability{
		ID:       "GHSA-dddd-eeee-ffff",
		Aliases:  []string{"CVE-2026-1002", "PYSEC-2026-1"},
		Summary:  "Prototype pollution in *props*",
		Severity: domain.SeverityCritical,
		AffectedRanges: []domain.AffectedRange{
			{Events: []domain.RangeEvent{introduced("18.0.0"), {Kind: domain.RangeEventKindLastAffected, Version: "18.2.0"}}},
			{Events: []domain.RangeEvent{introduced("19.0.0-rc.0")}},
		},
		Page: "https://osv.dev/vulnerability/GHSA-dddd-eeee-ffff",
	}
	reactMalware = domain.Vulnerability{
		ID:               "MAL-2026-1",
		Summary:          "Malicious code in react (npm)",
		Severity:         domain.SeverityUnknown,
		AffectedVersions: []string{"17.0.0", "17.0.1", "17.0.2", "18.0.0", "18.1.0", "18.2.0", "18.2.1"},
		Page:             "https://osv.dev/vulnerability/MAL-2026-1",
	}
)

func TestVulnerableDependencyGetsErrorDiagnostic(t *testing.T) {
	s, uri := openVulnerable(t, knownVulnerabilities{installedReact: {reactXSS}}, vulnerableLock)

	got := lastDiagnostics(t, s)

	want := publishedDiagnostics{URI: uri, Version: 1, Diagnostics: []diagnostic{{
		Range:    reactSpec,
		Severity: 1,
		Code:     "dependency-guard/vulnerable",
		Source:   "dependency-guard",
		Message: "Installed version 18.2.0 is affected by GHSA-aaaa-bbbb-cccc (high): Cross-site scripting in hydration. " +
			"Nearest unaffected version: 18.3.1",
	}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("diagnostics = %+v\nwant %+v", got, want)
	}
}

func TestVulnerableDependencyGetsInlayHint(t *testing.T) {
	s, uri := openVulnerable(t, knownVulnerabilities{installedReact: {reactXSS}}, vulnerableLock)

	got := s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))

	labels := []string{}
	for _, hint := range got {
		if hint.Position != afterReactSpec {
			t.Errorf("hint %q at %+v, want after the spec %+v", hint.Label[0].Value, hint.Position, afterReactSpec)
		}
		labels = append(labels, hint.Label[0].Value)
	}
	if want := []string{"⚠ HIGH → 18.3.1", "↑ 18.3.1 · 19.0.0"}; !reflect.DeepEqual(labels, want) {
		t.Errorf("hint labels = %q, want %q", labels, want)
	}
	if !strings.HasPrefix(got[0].Label[0].Tooltip, "Installed version 18.2.0 is affected by GHSA-aaaa-bbbb-cccc") {
		t.Errorf("tooltip = %q, want the diagnostic message", got[0].Label[0].Tooltip)
	}
}

func TestVulnerabilityHintAndMessage(t *testing.T) {
	many := []domain.Vulnerability{}
	for i := range 6 {
		vuln := reactXSS
		vuln.ID = fmt.Sprintf("GHSA-%d", i)
		vuln.Severity = []domain.Severity{domain.SeverityLow, domain.SeverityMedium}[i%2]
		many = append(many, vuln)
	}
	tests := []struct {
		name        string
		vulns       []domain.Vulnerability
		wantLabel   string
		wantMessage string
	}{
		{
			name:      "most severe of several",
			vulns:     []domain.Vulnerability{reactMalware, reactXSS, reactPollution},
			wantLabel: "⚠ CRITICAL → 18.3.1",
			wantMessage: "Installed version 18.2.0 is affected by 3 known vulnerabilities, the most severe critical: " +
				"GHSA-dddd-eeee-ffff, GHSA-aaaa-bbbb-cccc, MAL-2026-1. Nearest unaffected version: 18.3.1",
		},
		{
			name:        "severity unknown",
			vulns:       []domain.Vulnerability{reactMalware},
			wantLabel:   "⚠ VULNERABLE → 18.3.1",
			wantMessage: "Installed version 18.2.0 is affected by MAL-2026-1 (severity unknown): Malicious code in react (npm). Nearest unaffected version: 18.3.1",
		},
		{
			name: "no unaffected version",
			vulns: []domain.Vulnerability{{
				ID:             "GHSA-open",
				Severity:       domain.SeverityLow,
				AffectedRanges: []domain.AffectedRange{{Events: []domain.RangeEvent{introduced("")}}},
			}},
			wantLabel:   "⚠ LOW",
			wantMessage: "Installed version 18.2.0 is affected by GHSA-open (low). No unaffected version found",
		},
		{
			name:      "IDs cut after four",
			vulns:     many,
			wantLabel: "⚠ MEDIUM → 18.3.1",
			wantMessage: "Installed version 18.2.0 is affected by 6 known vulnerabilities, the most severe medium: " +
				"GHSA-1, GHSA-3, GHSA-5, GHSA-0 and 2 more. Nearest unaffected version: 18.3.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, uri := openVulnerable(t, knownVulnerabilities{installedReact: tt.vulns}, vulnerableLock)

			hints := s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))
			diagnostics := lastDiagnostics(t, s).Diagnostics

			if len(hints) == 0 || hints[0].Label[0].Value != tt.wantLabel {
				t.Errorf("hints = %+v, want the first labelled %q", hints, tt.wantLabel)
			}
			if len(diagnostics) != 1 || diagnostics[0].Message != tt.wantMessage {
				t.Errorf("diagnostics = %+v\nwant one with message %q", diagnostics, tt.wantMessage)
			}
		})
	}
}

func TestHoverShowsVulnerabilities(t *testing.T) {
	tests := []struct {
		name   string
		vulns  []domain.Vulnerability
		golden string
	}{
		{name: "several", vulns: []domain.Vulnerability{reactMalware, reactXSS, reactPollution}, golden: "vulnerable.md"},
		{name: "more than ten", vulns: elevenVulnerabilities(), golden: "many vulnerabilities.md"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, uri := openVulnerable(t, knownVulnerabilities{installedReact: tt.vulns}, vulnerableLock)

			got, ok := s.hover(t, uri, 2, 6)
			if !ok {
				t.Fatal("hover = null")
			}

			golden.AssertText(t, filepath.Join(hoverGoldens, tt.golden), got.Contents.Value+"\n")
		})
	}
}

func TestNoVulnerabilityClaimWithoutInstalledVersion(t *testing.T) {
	s, uri := openVulnerable(t, knownVulnerabilities{installedReact: {reactXSS}}, "")

	if got := lastDiagnostics(t, s).Diagnostics; len(got) != 0 {
		t.Errorf("diagnostics = %+v, want none without a lock-file", got)
	}
	for _, hint := range s.inlayHints(t, uri, rangeOf(0, 0, 4, 1)) {
		if strings.HasPrefix(hint.Label[0].Value, "⚠") {
			t.Errorf("hint %q, want no vulnerability hint without a lock-file", hint.Label[0].Value)
		}
	}
}

func TestClosingDocumentClearsDiagnostics(t *testing.T) {
	s, uri := openVulnerable(t, knownVulnerabilities{installedReact: {reactXSS}}, vulnerableLock)
	if got := lastDiagnostics(t, s).Diagnostics; len(got) != 1 {
		t.Fatalf("diagnostics = %+v, want one before closing", got)
	}

	s.mustNotify(t, "textDocument/didClose", didClose(uri).params)
	s.waitProcessed(t)

	if got := lastDiagnostics(t, s); got.URI != uri || len(got.Diagnostics) != 0 {
		t.Errorf("diagnostics after didClose = %+v, want none for %s", got, uri)
	}
}

func openVulnerable(t *testing.T, vulns knownVulnerabilities, lock string) (*session, string) {
	t.Helper()
	return openVulnerableManifest(t, vulns, lock, lockedManifest, refreshingClient())
}

func openVulnerableManifest(t *testing.T, vulns knownVulnerabilities, lock, manifest string, client map[string]any) (*session, string) {
	t.Helper()
	dir := t.TempDir()
	if lock != "" {
		writeFile(t, filepath.Join(dir, "package-lock.json"), lock)
	}
	uri := manifestURI(dir)
	s := startSessionWith(t, sessionOptions{lookups: immediateVersionChecks{}, registry: testRegistry, vulnerabilities: vulns})
	s.mustCall(t, "initialize", client)
	s.mustNotify(t, "textDocument/didOpen", didOpen(uri, 1, manifest).params)
	s.waitRefresh(t)
	return s, uri
}

func lastDiagnostics(t *testing.T, s *session) publishedDiagnostics {
	t.Helper()
	published := s.client.TakeNotifications("textDocument/publishDiagnostics")
	if len(published) == 0 {
		t.Fatal("no diagnostics published")
	}
	return decodeDiagnostics(t, published[len(published)-1])
}

func decodeDiagnostics(t *testing.T, msg lspclient.Message) publishedDiagnostics {
	t.Helper()
	var got publishedDiagnostics
	if err := json.Unmarshal(msg.Params, &got); err != nil {
		t.Fatalf("decode diagnostics %s: %v", msg.Params, err)
	}
	return got
}

func elevenVulnerabilities() []domain.Vulnerability {
	vulns := []domain.Vulnerability{}
	for i := range 11 {
		vulns = append(vulns, domain.Vulnerability{
			ID:             fmt.Sprintf("GHSA-%02d", i),
			Severity:       domain.SeverityMedium,
			AffectedRanges: []domain.AffectedRange{{Events: []domain.RangeEvent{introduced(""), fixed("18.3.1")}}},
		})
	}
	vulns[0].AffectedRanges = []domain.AffectedRange{{Events: []domain.RangeEvent{introduced("")}}}
	return vulns
}

func introduced(version string) domain.RangeEvent {
	return domain.RangeEvent{Kind: domain.RangeEventKindIntroduced, Version: version}
}

func fixed(version string) domain.RangeEvent {
	return domain.RangeEvent{Kind: domain.RangeEventKindFixed, Version: version}
}
