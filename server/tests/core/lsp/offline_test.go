package lsp_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func TestHoverSaysWhyVersionsAreUnknown(t *testing.T) {
	tests := []struct {
		name     string
		class    error
		wantLine string
	}{
		{name: "private package", class: domain.ErrNotFound, wantLine: "Not found on npm: a private package, or one not published there"},
		{name: "authorization asked", class: domain.ErrUnauthorized, wantLine: "npm asks for authorization: private packages are not supported yet"},
		{name: "offline", class: domain.ErrNetwork, wantLine: "npm could not be reached: versions unknown"},
		{name: "timed out", class: domain.ErrTimeout, wantLine: "npm could not be reached: versions unknown"},
		{name: "rate limited", class: domain.ErrRateLimited, wantLine: "npm limits requests: versions unknown for now"},
		{name: "unreadable answer", class: domain.ErrParse, wantLine: "Versions unknown: the lookup failed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			registry := failingRegistry{fakeRegistry: testRegistry, failures: map[string]error{"react": fmt.Errorf("fetch react: %w", tt.class)}}
			s, uri := openConfigured(t, map[string]any{"updates": map[string]any{"diagnostic": "warning"}}, registry, knownVulnerabilities{}, lockedManifest)

			hover, _ := s.hover(t, uri, 2, 6)
			hints := s.inlayHints(t, uri, rangeOf(0, 0, 4, 1))
			diagnostics := lastDiagnostics(t, s).Diagnostics

			if want := "Version constraint `^18.2.0`\n\n" + tt.wantLine + "\n\nInstalled version: 18.2.0"; !strings.Contains(hover.Contents.Value, want) {
				t.Errorf("hover = %q, want it to contain %q", hover.Contents.Value, want)
			}
			if len(hints) != 0 || len(diagnostics) != 0 {
				t.Errorf("hints = %+v, diagnostics = %+v, want none for a failed lookup", hints, diagnostics)
			}
		})
	}
}

func TestHoverSaysVulnerabilitiesAreUnknown(t *testing.T) {
	s, uri := openConfigured(t, map[string]any{}, testRegistry, unreachableVulnerabilities{}, lockedManifest)

	hover, _ := s.hover(t, uri, 2, 6)

	want := "Installed version: 18.2.0\n\nVulnerabilities unknown: the vulnerability database could not be reached"
	if !strings.Contains(hover.Contents.Value, want) {
		t.Errorf("hover = %q, want it to contain %q", hover.Contents.Value, want)
	}
	if got := lastDiagnostics(t, s).Diagnostics; len(got) != 0 {
		t.Errorf("diagnostics = %+v, want none", got)
	}
}

func TestHoverSaysNothingOfUncheckedVulnerabilitiesWithChecksOff(t *testing.T) {
	s, uri := openConfigured(t, map[string]any{"vulnerabilities": map[string]any{"enabled": false}}, testRegistry, unreachableVulnerabilities{}, lockedManifest)

	if hover, _ := s.hover(t, uri, 2, 6); strings.Contains(hover.Contents.Value, "Vulnerabilities") {
		t.Errorf("hover = %q, want nothing about vulnerabilities", hover.Contents.Value)
	}
}

func (r failingRegistry) FetchMetadata(ctx context.Context, pkg domain.Package) (domain.PackageMetadata, error) {
	if err, ok := r.failures[pkg.Name]; ok {
		return domain.PackageMetadata{}, err
	}
	return r.fakeRegistry.FetchMetadata(ctx, pkg)
}

func (r failingRegistry) FetchDetails(ctx context.Context, pkg domain.Package) (domain.PackageDetails, error) {
	if err, ok := r.failures[pkg.Name]; ok {
		return domain.PackageDetails{}, err
	}
	return r.fakeRegistry.FetchDetails(ctx, pkg)
}

func (unreachableVulnerabilities) FetchVulnerabilities(
	context.Context, []domain.PackageVersion,
) (map[domain.PackageVersion]domain.VulnerabilityReport, error) {
	return nil, fmt.Errorf("query: %w", domain.ErrNetwork)
}
