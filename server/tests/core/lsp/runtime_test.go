package lsp_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/languages/php"
)

const phpManifest = `{
  "require": {
    "php": "^8.2"
  }
}`

var (
	runtimePHP   = domain.PackageVersion{Package: php.Runtime, Version: "8.5.11"}
	phpSmuggling = domain.Vulnerability{
		ID:             "GHSA-qc49-hpvq-g2w6",
		Aliases:        []string{"CVE-2026-129289"},
		Summary:        "PHP-FPM request smuggling",
		Severity:       domain.SeverityCritical,
		AffectedRanges: []domain.AffectedRange{{Events: []domain.RangeEvent{introduced("8.5.0"), fixed("8.5.13")}}},
		Page:           "https://github.com/php/php-src/security/advisories/GHSA-qc49-hpvq-g2w6",
	}
	phpReleases = fakeRegistry{versions: map[string][]string{"php": {"8.5.11", "8.5.12", "8.5.13"}}}
)

func TestVulnerableRuntimeNamesWhereItsVersionComesFrom(t *testing.T) {
	vulns := knownVulnerabilities{
		runtimePHP: {phpSmuggling},
		{Package: php.Runtime, Version: "8.5.12"}: {phpSmuggling},
	}
	runtimes := fixedRuntimes{{PackageVersion: runtimePHP, Origin: "php on PATH"}}
	s, uri := openRuntime(t, vulns, runtimes)

	diagnostics := lastDiagnostics(t, s).Diagnostics
	hints := s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))
	hover, _ := s.hover(t, uri, 2, 6)
	actions := s.codeActions(t, uri, rangeOf(2, 0, 2, 17), nil)

	wantMessage := "Installed version 8.5.11 (php on PATH) is affected by GHSA-qc49-hpvq-g2w6 (critical): " +
		"PHP-FPM request smuggling. Nearest unaffected version: 8.5.13"
	if len(diagnostics) != 1 || diagnostics[0].Message != wantMessage {
		t.Errorf("diagnostics = %+v\nwant one with message %q", diagnostics, wantMessage)
	}
	if labels := hintLabels(hints); len(labels) != 1 || labels[0] != "⚠ CRITICAL → 8.5.13" {
		t.Errorf("hints = %v, want ⚠ CRITICAL → 8.5.13", labels)
	}
	if want := "Vulnerabilities in 8.5.11 (php on PATH):"; !strings.Contains(hover.Contents.Value, want) {
		t.Errorf("hover = %q, want it to contain %q", hover.Contents.Value, want)
	}
	for _, title := range actionTitles(actions) {
		if strings.HasPrefix(title, "Update php") {
			t.Errorf("action %q, want no edit of the requirement: it does not upgrade PHP", title)
		}
	}
}

func TestHoverSaysRuntimeVersionIsUnknown(t *testing.T) {
	runtimes := fixedRuntimes{{PackageVersion: domain.PackageVersion{Package: php.Runtime}, Err: fmt.Errorf("find php: %w", domain.ErrNotFound)}}
	s, uri := openRuntime(t, knownVulnerabilities{runtimePHP: {phpSmuggling}}, runtimes)

	hover, _ := s.hover(t, uri, 2, 6)

	if want := "Vulnerabilities unknown: the installed version could not be found"; !strings.Contains(hover.Contents.Value, want) {
		t.Errorf("hover = %q, want it to contain %q", hover.Contents.Value, want)
	}
	if got := lastDiagnostics(t, s).Diagnostics; len(got) != 0 {
		t.Errorf("diagnostics = %+v, want none without a version", got)
	}
}

func openRuntime(t *testing.T, vulns knownVulnerabilities, runtimes fixedRuntimes) (*session, string) {
	t.Helper()
	uri := "file://" + filepath.ToSlash(filepath.Join(t.TempDir(), "composer.json"))
	s := startSessionWith(t, sessionOptions{lookups: immediateVersionChecks{}, registry: phpReleases, vulnerabilities: vulns, runtimes: runtimes})
	s.mustCall(t, "initialize", refreshingClient())
	s.mustNotify(t, "textDocument/didOpen", didOpen(uri, 1, phpManifest).params)
	s.waitRefresh(t)
	return s, uri
}

func (r fixedRuntimes) Runtimes(context.Context, domain.Manifest) []domain.RuntimeVersion {
	return r
}
