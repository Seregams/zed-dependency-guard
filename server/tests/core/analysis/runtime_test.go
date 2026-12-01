package analysis_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"testing/synctest"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/languages/php/versioning"
)

func TestVulnerableDependenciesOfRuntime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		vulns.known[runtimeAt("8.5.11")] = []domain.Vulnerability{affectedBy("GHSA-php", between("8.5.0", "8.5.13"))}
		vulns.known[runtimeAt("8.5.12")] = []domain.Vulnerability{affectedBy("GHSA-php", between("8.5.0", "8.5.13"))}
		runtimes := &fakeRuntimes{versions: []domain.RuntimeVersion{{PackageVersion: runtimeAt("8.5.11"), Origin: "php on PATH"}}}
		analyzer := runtimeAnalyzer(vulns, runtimes)

		mustAnalyze(t, analyzer, composerPath, 1, "php and extensions")
		synctest.Wait()

		got, ok := analyzer.VulnerableDependencies(composerKey, 1)
		want := []analysis.VulnerableDependency{{
			Dependency:         phpRequirement,
			Installed:          "8.5.11",
			Origin:             "php on PATH",
			Vulnerabilities:    vulns.known[runtimeAt("8.5.11")],
			Ignored:            []analysis.IgnoredVulnerability{},
			NearestSafeVersion: "8.5.13",
		}}
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("VulnerableDependencies = %#v, %v; want %#v: a runtime is checked without a lock-file and its requirement is not editable", got, ok, want)
		}
	})
}

func TestRuntimeWithoutVersion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		missing := fmt.Errorf("find php: %w", domain.ErrNotFound)
		runtimes := &fakeRuntimes{versions: []domain.RuntimeVersion{{PackageVersion: runtimeAt(""), Err: missing}}}
		analyzer := runtimeAnalyzer(vulns, runtimes)

		mustAnalyze(t, analyzer, composerPath, 1, "php and extensions")
		synctest.Wait()

		if got, _ := analyzer.VulnerableDependencies(composerKey, 1); len(got) != 0 {
			t.Errorf("VulnerableDependencies = %#v, want none without a version", got)
		}
		err := analyzer.VulnerabilityCheckError(composerKey, 1, phpRequirement)
		if !errors.Is(err, analysis.ErrRuntimeVersion) || !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("VulnerabilityCheckError = %v, want %v wrapping %v", err, analysis.ErrRuntimeVersion, domain.ErrNotFound)
		}
		if other := analyzer.VulnerabilityCheckError(composerKey, 1, extensionRequirement); other != nil {
			t.Errorf("VulnerabilityCheckError of an extension = %v, want nil: no runtime is named by it", other)
		}
		if asked := vulns.asked(); len(asked) != 0 {
			t.Errorf("vulnerability queries = %v, want none", asked)
		}
	})
}

func TestRuntimesFollowSettings(t *testing.T) {
	tests := []struct {
		name      string
		settings  analysis.Settings
		wantCalls int
	}{
		{name: "checks on", settings: analysis.Settings{CheckVulnerabilities: true}, wantCalls: 1},
		{name: "checks off", settings: analysis.Settings{CheckVulnerabilities: false}, wantCalls: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				runtimes := &fakeRuntimes{versions: []domain.RuntimeVersion{{PackageVersion: runtimeAt("8.5.13"), Origin: "php on PATH"}}}
				analyzer := runtimeAnalyzer(newVulnerabilities(), runtimes)
				analyzer.Configure(tt.settings)

				mustAnalyze(t, analyzer, composerPath, 1, "php and extensions")
				synctest.Wait()

				if calls := runtimes.count(); calls != tt.wantCalls {
					t.Errorf("runtime versions looked for %d times, want %d", calls, tt.wantCalls)
				}
			})
		})
	}
}

func runtimeAnalyzer(vulns *fakeVulnerabilities, runtimes *fakeRuntimes) *analysis.Analyzer {
	registry := newRegistry()
	registry.versions[phpPackage.Name] = []string{"8.5.11", "8.5.12", "8.5.13"}
	cfg := testConfig(settledClock(), registry)
	cfg.Languages = []domain.Language{{
		Manifests:       stubParser{fileName: "composer.json", manifests: map[string]domain.Manifest{"php and extensions": phpManifest}},
		Registry:        registry,
		Versions:        versioning.Composer(),
		Lockfiles:       newResolver(),
		Vulnerabilities: vulns,
		Runtimes:        runtimes,
	}}
	analyzer, _ := newAnalyzer(cfg)
	return analyzer
}

func runtimeAt(version string) domain.PackageVersion {
	return domain.PackageVersion{Package: phpPackage, Version: version}
}

func (r *fakeRuntimes) Runtimes(context.Context, domain.Manifest) []domain.RuntimeVersion {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	return r.versions
}

func (r *fakeRuntimes) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}
