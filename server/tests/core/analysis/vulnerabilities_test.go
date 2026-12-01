package analysis_test

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"testing/synctest"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func TestVulnerableDependenciesListVulnerableInstalledVersions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{affectedBy("GHSA-1", between("", "18.3.1"))}
		analyzer := analyzerWith(installing(installedAs("react", "react", "18.2.0"), installedAs("vue", "vue", "3.4.0")), vulns)

		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()

		got, ok := analyzer.VulnerableDependencies(packageKey, 1)
		want := []analysis.VulnerableDependency{{
			Dependency:         constraint("react", "dependencies", "react", "^18.0.0"),
			Installed:          "18.2.0",
			Vulnerabilities:    vulns.known[npmVersion("react", "18.2.0")],
			Ignored:            []analysis.IgnoredVulnerability{},
			NearestSafeVersion: "18.3.1",
		}}
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("VulnerableDependencies = %#v, %v, want %#v", got, ok, want)
		}
		wantAsked := [][]domain.PackageVersion{
			{npmVersion("react", "18.2.0"), npmVersion("vue", "3.4.0")},
			{npmVersion("react", "18.3.1")},
		}
		if asked := vulns.asked(); !reflect.DeepEqual(asked, wantAsked) {
			t.Errorf("vulnerability queries = %v, want %v", asked, wantAsked)
		}
		if _, ok := analyzer.VulnerableDependencies(packageKey, 2); ok {
			t.Error("VulnerableDependencies for a version never analyzed = true, want false")
		}
	})
}

func TestVulnerableDependenciesConfirmNearestSafeVersionVersion(t *testing.T) {
	installed := npmVersion("chain", "1.0.0")
	own := func(id, version, fixed string) []domain.Vulnerability {
		return []domain.Vulnerability{affectedBy(id, between(version, fixed))}
	}
	tests := []struct {
		name     string
		known    map[domain.PackageVersion][]domain.Vulnerability
		failures map[domain.PackageVersion]error
		callErrs map[int]error
		want     string
	}{
		{
			name:  "first candidate clean",
			known: map[domain.PackageVersion][]domain.Vulnerability{installed: own("GHSA-1", "", "1.0.1")},
			want:  "1.0.1",
		},
		{
			name: "candidate with a vulnerability of its own passed over",
			known: map[domain.PackageVersion][]domain.Vulnerability{
				installed:                    own("GHSA-1", "", "1.0.1"),
				npmVersion("chain", "1.0.1"): own("GHSA-2", "1.0.1", "1.0.3"),
			},
			want: "1.0.3",
		},
		{
			name: "still affected after the last check",
			known: map[domain.PackageVersion][]domain.Vulnerability{
				installed:                    own("GHSA-1", "", "1.0.1"),
				npmVersion("chain", "1.0.1"): own("GHSA-2", "1.0.1", "1.0.2"),
				npmVersion("chain", "1.0.2"): own("GHSA-3", "1.0.2", "1.0.3"),
				npmVersion("chain", "1.0.3"): own("GHSA-4", "1.0.3", "1.0.4"),
			},
		},
		{
			name:     "candidate not checked",
			known:    map[domain.PackageVersion][]domain.Vulnerability{installed: own("GHSA-1", "", "1.0.1")},
			failures: map[domain.PackageVersion]error{npmVersion("chain", "1.0.1"): domain.ErrTimeout},
		},
		{
			name:     "candidates not checked at all",
			known:    map[domain.PackageVersion][]domain.Vulnerability{installed: own("GHSA-1", "", "1.0.1")},
			callErrs: map[int]error{1: domain.ErrRateLimited},
		},
		{
			name:  "no version without the vulnerability",
			known: map[domain.PackageVersion][]domain.Vulnerability{installed: own("GHSA-1", "", "")},
		},
		{
			name:  "range the scheme cannot read",
			known: map[domain.PackageVersion][]domain.Vulnerability{installed: own("GHSA-1", "", "1.0.x")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vulns := newVulnerabilities()
				vulns.known, vulns.failures, vulns.callErrs = tt.known, map[domain.PackageVersion]error{}, tt.callErrs
				for pkg, err := range tt.failures {
					vulns.failures[pkg] = err
				}
				analyzer := analyzerWith(installing(installedAs("chain", "chain", "1.0.0")), vulns)

				mustAnalyze(t, analyzer, packagePath, 1, "chain only")
				synctest.Wait()

				got, _ := analyzer.VulnerableDependencies(packageKey, 1)
				if len(got) != 1 || got[0].NearestSafeVersion != tt.want {
					t.Errorf("VulnerableDependencies = %#v, want one with nearest unaffected %q", got, tt.want)
				}
				if checks := len(vulns.asked()); checks > 4 {
					t.Errorf("vulnerability queries = %d, want at most the installed one and 3 checks", checks)
				}
			})
		})
	}
}

func TestVulnerableDependenciesWithoutRegistryAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		vulns.known[npmVersion("private", "1.0.0")] = []domain.Vulnerability{affectedBy("GHSA-1", between("", "1.0.1"))}
		analyzer := analyzerWith(installing(installedAs("private", "private", "1.0.0")), vulns)

		mustAnalyze(t, analyzer, packagePath, 1, "private only")
		synctest.Wait()

		got, _ := analyzer.VulnerableDependencies(packageKey, 1)
		if len(got) != 1 || got[0].NearestSafeVersion != "" || len(got[0].Vulnerabilities) != 1 {
			t.Errorf("VulnerableDependencies = %#v, want the vulnerability without a nearest version", got)
		}
	})
}

func TestVulnerableDependenciesNeedInstalledVersion(t *testing.T) {
	tests := []struct {
		name       string
		resolution domain.Resolution
	}{
		{name: "no lock-file", resolution: resolution(domain.LockfileStatusMissing)},
		{name: "several lock-files", resolution: resolution(domain.LockfileStatusAmbiguous, "/project/bun.lock", lockPath)},
		{name: "lock-file without the dependencies", resolution: installing()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vulns := newVulnerabilities()
				vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{affectedBy("GHSA-1", between("", "18.3.1"))}
				analyzer := analyzerWith(tt.resolution, vulns)

				mustAnalyze(t, analyzer, packagePath, 1, "constraints")
				synctest.Wait()

				if got, ok := analyzer.VulnerableDependencies(packageKey, 1); !ok || len(got) != 0 {
					t.Errorf("VulnerableDependencies = %#v, %v, want none", got, ok)
				}
				if asked := vulns.asked(); len(asked) != 0 {
					t.Errorf("vulnerability queries = %v, want none", asked)
				}
			})
		})
	}
}

func TestVulnerableDependenciesAskOnlyAboutConstraints(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		analyzer := analyzerWith(installing(installedAs("react", "react", "18.2.0"), installedAs("local", "local", "1.0.0")), vulns)

		mustAnalyze(t, analyzer, packagePath, 1, "other specs")
		synctest.Wait()

		want := [][]domain.PackageVersion{{npmVersion("react", "18.2.0")}}
		if asked := vulns.asked(); !reflect.DeepEqual(asked, want) {
			t.Errorf("vulnerability queries = %v, want only the dependency with a version constraint: %v", asked, want)
		}
	})
}

func TestVulnerableDependenciesSurviveFailedChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{affectedBy("GHSA-1", between("", "18.3.1"))}
		vulns.known[npmVersion("vue", "3.4.0")] = []domain.Vulnerability{affectedBy("GHSA-2", between("", "3.4.21"))}
		analyzer := analyzerWith(installing(installedAs("react", "react", "18.2.0"), installedAs("vue", "vue", "3.4.0")), vulns)
		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()

		vulns.set(fmt.Errorf("query: %w", domain.ErrNetwork), nil)
		mustAnalyze(t, analyzer, packagePath, 2, "constraints")
		synctest.Wait()
		if got, _ := analyzer.VulnerableDependencies(packageKey, 2); len(got) != 2 {
			t.Errorf("VulnerableDependencies after a failed check = %#v, want the two found before", got)
		}

		vulns.set(nil, nil)
		vulns.mu.Lock()
		vulns.failures[npmVersion("vue", "3.4.0")] = fmt.Errorf("record: %w", domain.ErrNotFound)
		vulns.mu.Unlock()
		mustAnalyze(t, analyzer, packagePath, 3, "constraints")
		synctest.Wait()
		if got, _ := analyzer.VulnerableDependencies(packageKey, 3); len(got) != 1 || got[0].Dependency.Name != "react" {
			t.Errorf("VulnerableDependencies after vue was not checked = %#v, want react only", got)
		}
	})
}

func TestVulnerableDependenciesFollowInstalledVersion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{affectedBy("GHSA-1", between("", "18.3.1"))}
		resolver := newResolver()
		resolver.set(installing(installedAs("react", "react", "18.2.0")), nil)
		cfg := testConfig(settledClock(), newRegistry())
		cfg.Languages[0].Lockfiles, cfg.Languages[0].Vulnerabilities = resolver, vulns
		analyzer, _ := newAnalyzer(cfg)
		mustAnalyze(t, analyzer, packagePath, 1, "react only")
		synctest.Wait()

		hold := make(chan struct{})
		vulns.set(nil, hold)
		resolver.set(installing(installedAs("react", "react", "18.3.1")), nil)
		mustAnalyze(t, analyzer, packagePath, 2, "react only")
		synctest.Wait()
		if got, _ := analyzer.VulnerableDependencies(packageKey, 2); len(got) != 0 {
			t.Errorf("VulnerableDependencies while 18.3.1 is checked = %#v, want none for the 18.2.0 found before", got)
		}

		close(hold)
		synctest.Wait()
		if got, _ := analyzer.VulnerableDependencies(packageKey, 2); len(got) != 0 {
			t.Errorf("VulnerableDependencies of 18.3.1 = %#v, want none", got)
		}
	})
}

func TestVulnerableDependenciesWhenLockfileCannotBeRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{affectedBy("GHSA-1", between("", "18.3.1"))}
		resolver := newResolver()
		resolver.set(installing(installedAs("react", "react", "18.2.0")), nil)
		cfg := testConfig(settledClock(), newRegistry())
		cfg.Languages[0].Lockfiles, cfg.Languages[0].Vulnerabilities = resolver, vulns
		analyzer, _ := newAnalyzer(cfg)
		mustAnalyze(t, analyzer, packagePath, 1, "react only")
		synctest.Wait()

		resolver.set(domain.Resolution{}, fmt.Errorf("read lock-file: %w", domain.ErrParse))
		mustAnalyze(t, analyzer, packagePath, 2, "react only")
		synctest.Wait()

		if got, _ := analyzer.VulnerableDependencies(packageKey, 2); len(got) != 0 {
			t.Errorf("VulnerableDependencies = %#v, want none while the lock-file cannot be read", got)
		}
	})
}

func TestForgetDropsVulnerableDependencies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{affectedBy("GHSA-1", between("", "18.3.1"))}
		analyzer := analyzerWith(installing(installedAs("react", "react", "18.2.0")), vulns)
		mustAnalyze(t, analyzer, packagePath, 1, "react only")
		synctest.Wait()

		analyzer.Forget(packageKey)
		vulns.set(errors.New("not asked again"), nil)
		mustAnalyze(t, analyzer, packagePath, 1, "react only")
		synctest.Wait()

		if got, _ := analyzer.VulnerableDependencies(packageKey, 1); len(got) != 0 {
			t.Errorf("VulnerableDependencies after Forget = %#v, want none", got)
		}
	})
}

func analyzerWith(found domain.Resolution, vulns *fakeVulnerabilities) *analysis.Analyzer {
	resolver := newResolver()
	resolver.set(found, nil)
	cfg := testConfig(settledClock(), newRegistry())
	cfg.Languages[0].Lockfiles, cfg.Languages[0].Vulnerabilities = resolver, vulns
	analyzer, _ := newAnalyzer(cfg)
	return analyzer
}

func installing(top ...domain.InstalledVersion) domain.Resolution {
	found := resolution(domain.LockfileStatusFound, lockPath)
	for _, installed := range top {
		found.Installed.TopLevel = append(found.Installed.TopLevel, installed)
		found.Installed.All = append(found.Installed.All, installed.PackageVersion)
	}
	return found
}
