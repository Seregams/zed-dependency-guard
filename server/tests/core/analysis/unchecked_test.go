package analysis_test

import (
	"errors"
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func TestVulnerabilityCheckError(t *testing.T) {
	react := constraint("react", "dependencies", "react", "^18.0.0")
	offline := fmt.Errorf("query OSV: %w", domain.ErrNetwork)
	tests := []struct {
		name      string
		whole     error
		failures  map[domain.PackageVersion]error
		settings  analysis.Settings
		installed string
		wantClass error
	}{
		{name: "checked", installed: "18.2.0", settings: analysis.Settings{CheckVulnerabilities: true}},
		{name: "the whole check failed", whole: offline, installed: "18.2.0", settings: analysis.Settings{CheckVulnerabilities: true}, wantClass: domain.ErrNetwork},
		{
			name:      "its package failed",
			failures:  map[domain.PackageVersion]error{npmVersion("react", "18.2.0"): fmt.Errorf("record: %w", domain.ErrParse)},
			installed: "18.2.0",
			settings:  analysis.Settings{CheckVulnerabilities: true},
			wantClass: domain.ErrParse,
		},
		{
			name:      "another package failed",
			failures:  map[domain.PackageVersion]error{npmVersion("vue", "3.4.0"): fmt.Errorf("record: %w", domain.ErrParse)},
			installed: "18.2.0",
			settings:  analysis.Settings{CheckVulnerabilities: true},
		},
		{name: "checks off", whole: offline, installed: "18.2.0", settings: analysis.Settings{CheckVulnerabilities: false}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				vulns := newVulnerabilities()
				vulns.err = tt.whole
				vulns.failures = tt.failures
				analyzer := analyzerWith(installing(installedAs("react", "react", "18.2.0"), installedAs("vue", "vue", "3.4.0")), vulns)
				analyzer.Configure(tt.settings)

				mustAnalyze(t, analyzer, packagePath, 1, "constraints")
				synctest.Wait()
				err := analyzer.VulnerabilityCheckError(packageKey, 1, react)

				if tt.wantClass == nil && err != nil || tt.wantClass != nil && !errors.Is(err, tt.wantClass) {
					t.Errorf("VulnerabilityCheckError = %v, want %v", err, tt.wantClass)
				}
				if other := analyzer.VulnerabilityCheckError(packageKey, 2, react); other != nil {
					t.Errorf("VulnerabilityCheckError for a version never analyzed = %v, want nil", other)
				}
			})
		})
	}
}

func TestVulnerabilityCheckErrorClearsWhenChecked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		react := constraint("react", "dependencies", "react", "^18.0.0")
		vulns := newVulnerabilities()
		vulns.set(fmt.Errorf("query OSV: %w", domain.ErrNetwork), nil)
		analyzer := analyzerWith(installing(installedAs("react", "react", "18.2.0")), vulns)
		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()
		failed := analyzer.VulnerabilityCheckError(packageKey, 1, react)

		vulns.set(nil, nil)
		mustAnalyze(t, analyzer, packagePath, 2, "constraints")
		synctest.Wait()

		if failed == nil {
			t.Fatal("VulnerabilityCheckError after a failed check = nil, want the failure")
		}
		if err := analyzer.VulnerabilityCheckError(packageKey, 2, react); err != nil {
			t.Errorf("VulnerabilityCheckError after a check that worked = %v, want nil", err)
		}
	})
}
