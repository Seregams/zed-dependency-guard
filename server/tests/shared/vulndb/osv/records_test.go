package osv_test

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/golden"
)

func TestFetchVulnerabilitiesTranslatesRealRecords(t *testing.T) {
	tests := []struct {
		name     string
		packages []domain.PackageVersion
		ids      map[string][]string
	}{
		{
			name:     "minimist-two-affected-entries",
			packages: []domain.PackageVersion{packageVersion(npmEcosystem, "minimist", "1.2.0")},
			ids:      map[string][]string{"npm/minimist@1.2.0": {"GHSA-vh95-rmgr-6w4m", "GHSA-xvch-5gv4-984h"}},
		},
		{
			name:     "lodash-other-packages-left-out",
			packages: []domain.PackageVersion{packageVersion(npmEcosystem, "lodash", "4.17.20")},
			ids:      map[string][]string{"npm/lodash@4.17.20": {"GHSA-29mw-wpgm-hmr9", "GHSA-35jh-r3h4-6jhm"}},
		},
		{
			name:     "jinja2-aliased-records-merged",
			packages: []domain.PackageVersion{packageVersion(pypiEcosystem, "jinja2", "2.4")},
			ids: map[string][]string{"PyPI/jinja2@2.4": {
				"GHSA-462w-v97r-4m45", "GHSA-8r7q-cvjq-x353", "PYSEC-2014-8", "PYSEC-2019-217",
			}},
		},
		{
			name:     "flatmap-stream-unlinked-records-apart",
			packages: []domain.PackageVersion{packageVersion(npmEcosystem, "flatmap-stream", "0.1.1")},
			ids: map[string][]string{"npm/flatmap-stream@0.1.1": {
				"GHSA-9x64-5r7x-2q53", "GHSA-mh6f-8j2x-4483", "MAL-2025-20690",
			}},
		},
		{
			name:     "colors-last-affected-and-listed-versions",
			packages: []domain.PackageVersion{packageVersion(npmEcosystem, "colors", "1.4.1")},
			ids:      map[string][]string{"npm/colors@1.4.1": {"GHSA-5rqg-jm4f-cqx7", "GHSA-gh88-3pxp-6fm8"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startOSV(t, &osvServer{ids: tt.ids})

			reports, err := newSource(server.URL).FetchVulnerabilities(t.Context(), tt.packages)
			if err != nil {
				t.Fatalf("FetchVulnerabilities error = %v", err)
			}

			golden.AssertJSON(t, filepath.Join(goldenFixtures, tt.name+goldenSuffix), goldenJSON(t, reports))
		})
	}
}

func TestFetchVulnerabilitiesReadsRangeEvents(t *testing.T) {
	tests := []struct {
		name         string
		affected     string
		wantRanges   []domain.AffectedRange
		wantVersions []string
	}{
		{
			name:       "introduced 0 means since the first version",
			affected:   `[{"package":{"ecosystem":"npm","name":"pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]`,
			wantRanges: []domain.AffectedRange{{Events: []domain.RangeEvent{introduced(""), fixed("1.0.1")}}},
		},
		{
			name:       "last affected version of an ecosystem range",
			affected:   `[{"package":{"ecosystem":"npm","name":"pkg"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.2.0"},{"last_affected":"1.4.2"}]}]}]`,
			wantRanges: []domain.AffectedRange{{Events: []domain.RangeEvent{introduced("1.2.0"), lastAffected("1.4.2")}}},
		},
		{
			name:     "several introduced and fixed events in one range",
			affected: `[{"package":{"ecosystem":"npm","name":"pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.2.4"},{"introduced":"1.0.0"},{"fixed":"1.2.6"}]}]}]`,
			wantRanges: []domain.AffectedRange{{Events: []domain.RangeEvent{
				introduced(""), fixed("0.2.4"), introduced("1.0.0"), fixed("1.2.6"),
			}}},
		},
		{
			name:     "limit of a version kept, limit of * dropped",
			affected: `[{"package":{"ecosystem":"npm","name":"pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"limit":"*"},{"limit":"3.0.0"}]}]}]`,
			wantRanges: []domain.AffectedRange{{Events: []domain.RangeEvent{
				introduced("1.0.0"), {Kind: domain.RangeEventKindLimit, Version: "3.0.0"},
			}}},
		},
		{
			name:       "range left with no events dropped",
			affected:   `[{"package":{"ecosystem":"npm","name":"pkg"},"ranges":[{"type":"SEMVER","events":[{"limit":"*"},{"unknown":"1.0.0"}]}]}]`,
			wantRanges: []domain.AffectedRange{},
		},
		{
			name: "git and unknown range types left out",
			affected: `[{"package":{"ecosystem":"npm","name":"pkg"},"ranges":[` +
				`{"type":"GIT","repo":"https://github.com/o/pkg","events":[{"introduced":"0"},{"fixed":"6b9f2d3c"}]},` +
				`{"type":"CALVER","events":[{"introduced":"2024.1"}]},` +
				`{"type":"SEMVER","events":[{"introduced":"2.0.0"}]}]}]`,
			wantRanges: []domain.AffectedRange{{Events: []domain.RangeEvent{introduced("2.0.0")}}},
		},
		{
			name:         "listed versions without ranges",
			affected:     `[{"package":{"ecosystem":"npm","name":"pkg"},"versions":["1.0.1","1.0.0"]}]`,
			wantRanges:   []domain.AffectedRange{},
			wantVersions: []string{"1.0.0", "1.0.1"},
		},
		{
			name: "entries of other packages and ecosystems left out",
			affected: `[{"package":{"ecosystem":"npm","name":"pkg-es"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],"versions":["9.0.0"]},` +
				`{"package":{"ecosystem":"PyPI","name":"pkg"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"versions":["8.0.0"]},` +
				`{"package":{"ecosystem":"npm","name":"pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"}]}]}]`,
			wantRanges: []domain.AffectedRange{{Events: []domain.RangeEvent{introduced("1.0.0")}}},
		},
		{
			name: "two entries of the package",
			affected: `[{"package":{"ecosystem":"npm","name":"pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.2.1"}]}]},` +
				`{"package":{"ecosystem":"npm","name":"pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.3"}]}],"versions":["1.0.0"]}]`,
			wantRanges: []domain.AffectedRange{
				{Events: []domain.RangeEvent{introduced(""), fixed("0.2.1")}},
				{Events: []domain.RangeEvent{introduced("1.0.0"), fixed("1.2.3")}},
			},
			wantVersions: []string{"1.0.0"},
		},
		{
			name:       "no affected entries",
			affected:   `null`,
			wantRanges: []domain.AffectedRange{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startOSV(t, &osvServer{
				ids:     map[string][]string{"npm/pkg@1.0.0": {"GHSA-1"}},
				records: map[string]string{"GHSA-1": `{"id":"GHSA-1","affected":` + tt.affected + `}`},
			})

			report := fetchReport(t, server, packageVersion(npmEcosystem, "pkg", "1.0.0"))

			if len(report.Vulnerabilities) != 1 {
				t.Fatalf("vulnerabilities = %#v, want one", report.Vulnerabilities)
			}
			got := report.Vulnerabilities[0]
			if !reflect.DeepEqual(got.AffectedRanges, tt.wantRanges) {
				t.Errorf("AffectedRanges = %#v, want %#v", got.AffectedRanges, tt.wantRanges)
			}
			wantVersions := tt.wantVersions
			if wantVersions == nil {
				wantVersions = []string{}
			}
			if !reflect.DeepEqual(got.AffectedVersions, wantVersions) {
				t.Errorf("AffectedVersions = %#v, want %#v", got.AffectedVersions, wantVersions)
			}
		})
	}
}

func TestFetchVulnerabilitiesReadsSeverityLevels(t *testing.T) {
	tests := []struct {
		name   string
		fields string
		want   domain.Severity
	}{
		{name: "low", fields: `"database_specific":{"severity":"LOW"}`, want: domain.SeverityLow},
		{name: "moderate as GitHub writes it", fields: `"database_specific":{"severity":"MODERATE"}`, want: domain.SeverityMedium},
		{name: "medium", fields: `"database_specific":{"severity":"MEDIUM"}`, want: domain.SeverityMedium},
		{name: "high", fields: `"database_specific":{"severity":"HIGH"}`, want: domain.SeverityHigh},
		{name: "critical", fields: `"database_specific":{"severity":"CRITICAL"}`, want: domain.SeverityCritical},
		{name: "lower case", fields: `"database_specific":{"severity":"high"}`, want: domain.SeverityHigh},
		{name: "unknown level", fields: `"database_specific":{"severity":"SEVERE"}`, want: domain.SeverityUnknown},
		{name: "number instead of a level", fields: `"database_specific":{"severity":7.5}`, want: domain.SeverityUnknown},
		{name: "no severity in database_specific", fields: `"database_specific":{"cwe_ids":["CWE-1321"]}`, want: domain.SeverityUnknown},
		{name: "null database_specific", fields: `"database_specific":null`, want: domain.SeverityUnknown},
		{
			name:   "CVSS vector without a level",
			fields: `"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]`,
			want:   domain.SeverityUnknown,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startOSV(t, &osvServer{
				ids:     map[string][]string{"npm/pkg@1.0.0": {"GHSA-1"}},
				records: map[string]string{"GHSA-1": `{"id":"GHSA-1",` + tt.fields + `}`},
			})

			report := fetchReport(t, server, packageVersion(npmEcosystem, "pkg", "1.0.0"))

			if len(report.Vulnerabilities) != 1 || report.Vulnerabilities[0].Severity != tt.want {
				t.Errorf("vulnerabilities = %#v, want one with severity %q", report.Vulnerabilities, tt.want)
			}
		})
	}
}

func TestFetchVulnerabilitiesReadsSummaryAndReferences(t *testing.T) {
	server := startOSV(t, &osvServer{
		ids: map[string][]string{"npm/pkg@1.0.0": {"GHSA-1"}},
		records: map[string]string{"GHSA-1": `{"id":"GHSA-1","summary":"  Prototype pollution in pkg\n",` +
			`"references":[{"type":"ADVISORY","url":"https://github.com/advisories/GHSA-1"},{"type":"WEB"},` +
			`{"type":"PACKAGE","url":"https://github.com/o/pkg"}]}`},
	})

	got := fetchReport(t, server, packageVersion(npmEcosystem, "pkg", "1.0.0")).Vulnerabilities

	want := []domain.Vulnerability{{
		ID:               "GHSA-1",
		Aliases:          []string{},
		Summary:          "Prototype pollution in pkg",
		Severity:         domain.SeverityUnknown,
		AffectedRanges:   []domain.AffectedRange{},
		AffectedVersions: []string{},
		References:       []string{"https://github.com/advisories/GHSA-1", "https://github.com/o/pkg"},
		Page:             "https://osv.dev/vulnerability/GHSA-1",
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("vulnerabilities = %#v, want %#v", got, want)
	}
}

func TestFetchVulnerabilitiesLeavesOutWithdrawnRecords(t *testing.T) {
	server := startOSV(t, &osvServer{
		ids: map[string][]string{"npm/pkg@1.0.0": {"GHSA-1", "GHSA-2"}},
		records: map[string]string{
			"GHSA-1": syntheticRecord("GHSA-1"),
			"GHSA-2": `{"id":"GHSA-2","withdrawn":"` + withdrawnAt + `","aliases":["GHSA-1"]}`,
		},
	})

	got := fetchReport(t, server, packageVersion(npmEcosystem, "pkg", "1.0.0")).Vulnerabilities

	want := []domain.Vulnerability{syntheticVulnerability("GHSA-1")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("vulnerabilities = %#v, want %#v", got, want)
	}
}

func introduced(version string) domain.RangeEvent {
	return domain.RangeEvent{Kind: domain.RangeEventKindIntroduced, Version: version}
}

func fixed(version string) domain.RangeEvent {
	return domain.RangeEvent{Kind: domain.RangeEventKindFixed, Version: version}
}

func lastAffected(version string) domain.RangeEvent {
	return domain.RangeEvent{Kind: domain.RangeEventKindLastAffected, Version: version}
}
