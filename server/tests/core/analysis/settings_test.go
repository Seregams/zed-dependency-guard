package analysis_test

import (
	"reflect"
	"testing"
	"testing/synctest"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func TestVulnerabilityChecksOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{affectedBy("GHSA-1", between("", "18.3.1"))}
		analyzer := analyzerWith(installing(installedAs("react", "react", "18.2.0")), vulns)
		analyzer.Configure(analysis.Settings{CheckVulnerabilities: false})

		mustAnalyze(t, analyzer, packagePath, 1, "react only")
		synctest.Wait()

		if got, ok := analyzer.VulnerableDependencies(packageKey, 1); !ok || len(got) != 0 {
			t.Errorf("VulnerableDependencies = %#v, %v, want none for the analyzed version", got, ok)
		}
		if asked := vulns.asked(); len(asked) != 0 {
			t.Errorf("vulnerability queries = %v, want none", asked)
		}
		if _, ok := analyzer.Installed(packageKey, constraint("react", "dependencies", "react", "^18.0.0")); !ok {
			t.Error("Installed = false, want the lock-file resolved with checks off")
		}
		assertVersionChecks(t, analyzer, packageKey, 1, []wantLookup{{name: "react", latest: reactLatest}})
	})
}

func TestTurningVulnerabilityChecksOffDropsFindings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{affectedBy("GHSA-1", between("", "18.3.1"))}
		analyzer := analyzerWith(installing(installedAs("react", "react", "18.2.0")), vulns)
		mustAnalyze(t, analyzer, packagePath, 1, "react only")
		synctest.Wait()
		found, _ := analyzer.VulnerableDependencies(packageKey, 1)

		analyzer.Configure(analysis.Settings{CheckVulnerabilities: false})
		afterOff, _ := analyzer.VulnerableDependencies(packageKey, 1)
		analyzer.Configure(analysis.Settings{CheckVulnerabilities: true})
		beforeCheck, _ := analyzer.VulnerableDependencies(packageKey, 1)
		mustAnalyze(t, analyzer, packagePath, 2, "react only")
		synctest.Wait()
		afterCheck, _ := analyzer.VulnerableDependencies(packageKey, 2)

		if len(found) != 1 {
			t.Fatalf("VulnerableDependencies before = %#v, want one", found)
		}
		if len(afterOff) != 0 || len(beforeCheck) != 0 {
			t.Errorf("VulnerableDependencies after turning checks off = %#v, after turning them on = %#v, want none until checked again", afterOff, beforeCheck)
		}
		if !reflect.DeepEqual(afterCheck, found) {
			t.Errorf("VulnerableDependencies after checking again = %#v, want %#v", afterCheck, found)
		}
	})
}

func TestVulnerabilityChecksOffDuringLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		vulns := newVulnerabilities()
		vulns.known[npmVersion("react", "18.2.0")] = []domain.Vulnerability{affectedBy("GHSA-1", between("", "18.3.1"))}
		vulns.hold = make(chan struct{})
		analyzer := analyzerWith(installing(installedAs("react", "react", "18.2.0")), vulns)
		mustAnalyze(t, analyzer, packagePath, 1, "react only")
		synctest.Wait()

		analyzer.Configure(analysis.Settings{CheckVulnerabilities: false})
		close(vulns.hold)
		synctest.Wait()

		if got, _ := analyzer.VulnerableDependencies(packageKey, 1); len(got) != 0 {
			t.Errorf("VulnerableDependencies = %#v, want none from a check that ends after checks were turned off", got)
		}
	})
}
