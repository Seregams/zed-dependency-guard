package analysis_test

import (
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

var checkedAt = time.Date(2026, time.November, 13, 12, 0, 0, 0, time.UTC)

func TestIgnoredVulnerabilitiesDoNotCount(t *testing.T) {
	xss := affectedBy("GHSA-1", between("", "18.3.1"))
	xss.Aliases = []string{"CVE-2026-1001"}
	tests := []struct {
		name        string
		ignore      analysis.VulnerabilityIgnore
		wantIgnored bool
	}{
		{name: "by ID", ignore: analysis.VulnerabilityIgnore{ID: "GHSA-1"}, wantIgnored: true},
		{name: "by alias in other case", ignore: analysis.VulnerabilityIgnore{ID: "cve-2026-1001"}, wantIgnored: true},
		{name: "expiring later", ignore: analysis.VulnerabilityIgnore{ID: "GHSA-1", Expires: checkedAt.Add(time.Second)}, wantIgnored: true},
		{name: "expired at the check", ignore: analysis.VulnerabilityIgnore{ID: "GHSA-1", Expires: checkedAt}, wantIgnored: false},
		{name: "another vulnerability", ignore: analysis.VulnerabilityIgnore{ID: "GHSA-2"}, wantIgnored: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vulns := newVulnerabilities()
				vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{xss}
				analyzer := analyzerAt(checkedAt, installing(installedAs("react", "react", "18.2.0")), vulns)
				analyzer.Configure(analysis.Settings{CheckVulnerabilities: true, IgnoredVulnerabilities: []analysis.VulnerabilityIgnore{tt.ignore}})

				mustAnalyze(t, analyzer, packagePath, 1, "react only")
				synctest.Wait()
				exposures, _ := analyzer.VulnerableDependencies(packageKey, 1)
				findings, _ := analyzer.VulnerableDependenciesWithIgnored(packageKey, 1)

				if len(findings) != 1 {
					t.Fatalf("VulnerableDependenciesWithIgnored = %#v, want one", findings)
				}
				if tt.wantIgnored {
					want := []analysis.IgnoredVulnerability{{Vulnerability: xss, IgnoredAs: tt.ignore.ID}}
					if len(exposures) != 0 || len(findings[0].Vulnerabilities) != 0 || !reflect.DeepEqual(findings[0].Ignored, want) {
						t.Errorf("VulnerableDependencies = %#v, VulnerableDependenciesWithIgnored = %#v; want none exposed and %#v ignored", exposures, findings, want)
					}
					return
				}
				if len(exposures) != 1 || len(findings[0].Ignored) != 0 || exposures[0].NearestSafeVersion != "18.3.1" {
					t.Errorf("VulnerableDependencies = %#v, want the vulnerability counted with 18.3.1 as the nearest", exposures)
				}
			})
		})
	}
}

func TestNearestSafeVersionLeavesIgnoredOut(t *testing.T) {
	unfixed := affectedBy("GHSA-unfixed", between("", ""))
	fixedLater := affectedBy("GHSA-fixed", between("", "18.3.1"))
	tests := []struct {
		name        string
		ignored     string
		wantNearest string
	}{
		{name: "nothing ignored", ignored: "", wantNearest: ""},
		{name: "the vulnerability without a fix ignored", ignored: "GHSA-unfixed", wantNearest: "18.3.1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vulns := newVulnerabilities()
				vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{unfixed, fixedLater}
				analyzer := analyzerAt(checkedAt, installing(installedAs("react", "react", "18.2.0")), vulns)
				analyzer.Configure(analysis.Settings{CheckVulnerabilities: true, IgnoredVulnerabilities: []analysis.VulnerabilityIgnore{{ID: tt.ignored}}})

				mustAnalyze(t, analyzer, packagePath, 1, "react only")
				synctest.Wait()

				got, _ := analyzer.VulnerableDependencies(packageKey, 1)
				if len(got) != 1 || got[0].NearestSafeVersion != tt.wantNearest {
					t.Errorf("VulnerableDependencies = %#v, want one with nearest unaffected %q", got, tt.wantNearest)
				}
			})
		})
	}
}

func TestCandidateWithOnlyIgnoredVulnerabilitiesIsConfirmed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{affectedBy("GHSA-1", between("", "18.3.1"))}
		vulns.known[npmVersion("react", "18.3.1")] = []domain.Vulnerability{affectedBy("GHSA-2", between("18.3.0", "19.0.0"))}
		analyzer := analyzerAt(checkedAt, installing(installedAs("react", "react", "18.2.0")), vulns)
		analyzer.Configure(analysis.Settings{CheckVulnerabilities: true, IgnoredVulnerabilities: []analysis.VulnerabilityIgnore{{ID: "GHSA-2"}}})

		mustAnalyze(t, analyzer, packagePath, 1, "react only")
		synctest.Wait()

		got, _ := analyzer.VulnerableDependencies(packageKey, 1)
		if len(got) != 1 || got[0].NearestSafeVersion != "18.3.1" {
			t.Errorf("VulnerableDependencies = %#v, want 18.3.1 as the nearest despite its ignored vulnerability", got)
		}
	})
}

func analyzerAt(now time.Time, found domain.Resolution, vulns *fakeVulnerabilities) *analysis.Analyzer {
	resolver := newResolver()
	resolver.set(found, nil)
	clock := settledClock()
	clock.setNow(now)
	cfg := testConfig(clock, newRegistry())
	cfg.Languages[0].Lockfiles, cfg.Languages[0].Vulnerabilities = resolver, vulns
	analyzer, _ := newAnalyzer(cfg)
	return analyzer
}
