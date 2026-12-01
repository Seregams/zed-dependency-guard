package osv_test

import (
	"reflect"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func TestFetchVulnerabilitiesMergesAliasedRecords(t *testing.T) {
	tests := []struct {
		name    string
		records map[string]string
		want    []domain.Vulnerability
	}{
		{
			name: "record naming another as its alias",
			records: map[string]string{
				"GHSA-1":  syntheticRecord("GHSA-1", "CVE-1"),
				"PYSEC-1": syntheticRecord("PYSEC-1", "CVE-1", "GHSA-1"),
			},
			want: []domain.Vulnerability{syntheticVulnerability("GHSA-1", "CVE-1", "PYSEC-1")},
		},
		{
			name: "alias named in one direction only",
			records: map[string]string{
				"GHSA-1": syntheticRecord("GHSA-1"),
				"MAL-1":  syntheticRecord("MAL-1", "GHSA-1"),
			},
			want: []domain.Vulnerability{syntheticVulnerability("GHSA-1", "MAL-1")},
		},
		{
			name: "records sharing an alias only",
			records: map[string]string{
				"GHSA-1":  syntheticRecord("GHSA-1", "CVE-1"),
				"PYSEC-1": syntheticRecord("PYSEC-1", "CVE-1"),
			},
			want: []domain.Vulnerability{syntheticVulnerability("GHSA-1", "CVE-1", "PYSEC-1")},
		},
		{
			name: "two groups joined by a later record",
			records: map[string]string{
				"A-1": syntheticRecord("A-1", "CVE-1"),
				"B-1": syntheticRecord("B-1", "CVE-2"),
				"C-1": syntheticRecord("C-1", "CVE-1", "CVE-2"),
			},
			want: []domain.Vulnerability{syntheticVulnerability("A-1", "B-1", "C-1", "CVE-1", "CVE-2")},
		},
		{
			name: "unrelated records stay apart",
			records: map[string]string{
				"GHSA-1": syntheticRecord("GHSA-1", "CVE-1"),
				"GHSA-2": syntheticRecord("GHSA-2", "CVE-2"),
				"MAL-1":  syntheticRecord("MAL-1"),
			},
			want: []domain.Vulnerability{
				syntheticVulnerability("GHSA-1", "CVE-1"),
				syntheticVulnerability("GHSA-2", "CVE-2"),
				syntheticVulnerability("MAL-1"),
			},
		},
		{
			name: "own ID and empty aliases ignored",
			records: map[string]string{
				"GHSA-1": syntheticRecord("GHSA-1", "GHSA-1", ""),
				"GHSA-2": syntheticRecord("GHSA-2", ""),
			},
			want: []domain.Vulnerability{syntheticVulnerability("GHSA-1"), syntheticVulnerability("GHSA-2")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ids := []string{}
			for id := range tt.records {
				ids = append(ids, id)
			}
			server := startOSV(t, &osvServer{ids: map[string][]string{"npm/pkg@1.0.0": ids}, records: tt.records})

			got := fetchReport(t, server, packageVersion(npmEcosystem, "pkg", "1.0.0")).Vulnerabilities

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("vulnerabilities = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestFetchVulnerabilitiesKeepsFieldsOfEveryAliasedRecord(t *testing.T) {
	tests := []struct {
		name    string
		records map[string]string
		want    domain.Vulnerability
	}{
		{
			name: "summary, severity, ranges, versions and references",
			records: map[string]string{
				"GHSA-1": `{"id":"GHSA-1","database_specific":{"severity":"LOW"},` +
					`"affected":[{"package":{"ecosystem":"npm","name":"pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}],"versions":["1.0.0"]}],` +
					`"references":[{"url":"https://a.example"},{"url":"https://b.example"}]}`,
				"PYSEC-1": `{"id":"PYSEC-1","aliases":["GHSA-1"],"summary":"Code injection","database_specific":{"severity":"HIGH"},` +
					`"affected":[{"package":{"ecosystem":"npm","name":"pkg"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0.1"}]},` +
					`{"type":"ECOSYSTEM","events":[{"introduced":"2.0.0"},{"fixed":"2.0.3"}]}],"versions":["2.0.0","1.0.0","0.9.0"]}],` +
					`"references":[{"url":"https://b.example"},{"url":"https://c.example"}]}`,
			},
			want: domain.Vulnerability{
				ID:       "GHSA-1",
				Aliases:  []string{"PYSEC-1"},
				Summary:  "Code injection",
				Severity: domain.SeverityHigh,
				AffectedRanges: []domain.AffectedRange{
					{Events: []domain.RangeEvent{introduced(""), fixed("1.0.1")}},
					{Events: []domain.RangeEvent{introduced("2.0.0"), fixed("2.0.3")}},
				},
				AffectedVersions: []string{"0.9.0", "1.0.0", "2.0.0"},
				References:       []string{"https://a.example", "https://b.example", "https://c.example"},
				Page:             "https://osv.dev/vulnerability/GHSA-1",
			},
		},
		{
			name: "summary of the smallest ID and a known severity over an unknown one",
			records: map[string]string{
				"GHSA-1":  `{"id":"GHSA-1","aliases":["CVE-1"],"summary":"From GitHub"}`,
				"PYSEC-1": `{"id":"PYSEC-1","aliases":["CVE-1"],"summary":"From PyPA","database_specific":{"severity":"MODERATE"}}`,
			},
			want: domain.Vulnerability{
				ID:               "GHSA-1",
				Aliases:          []string{"CVE-1", "PYSEC-1"},
				Summary:          "From GitHub",
				Severity:         domain.SeverityMedium,
				AffectedRanges:   []domain.AffectedRange{},
				AffectedVersions: []string{},
				References:       []string{},
				Page:             "https://osv.dev/vulnerability/GHSA-1",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startOSV(t, &osvServer{
				ids:     map[string][]string{"npm/pkg@1.0.0": {"GHSA-1", "PYSEC-1"}},
				records: tt.records,
			})

			got := fetchReport(t, server, packageVersion(npmEcosystem, "pkg", "1.0.0")).Vulnerabilities

			if !reflect.DeepEqual(got, []domain.Vulnerability{tt.want}) {
				t.Errorf("vulnerabilities = %#v, want %#v", got, tt.want)
			}
		})
	}
}
