package osv_test

import (
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/vulndb/osv"
)

func TestDefaultConfigCachesQueriesAndRecords(t *testing.T) {
	cfg := osv.DefaultConfig(nil, testEcosystems)

	if cfg.BaseURL != "https://api.osv.dev" || cfg.Queries.TTL != queryTTL || cfg.Records.TTL != recordTTL {
		t.Errorf("DefaultConfig = %+v, want api.osv.dev, queries for %v, records for %v", cfg, queryTTL, recordTTL)
	}
	if cfg.Queries.NegativeTTL != negativeTTL || cfg.Records.NegativeTTL != negativeTTL {
		t.Errorf("negative TTLs = %v, %v, want %v", cfg.Queries.NegativeTTL, cfg.Records.NegativeTTL, negativeTTL)
	}
}

func TestFetchVulnerabilitiesAnswersFromCache(t *testing.T) {
	server := startOSV(t, &osvServer{ids: map[string][]string{
		"npm/lodash@4.17.20":    {"GHSA-29mw-wpgm-hmr9", "GHSA-35jh-r3h4-6jhm"},
		"npm/lodash-es@4.17.20": {"GHSA-29mw-wpgm-hmr9"},
	}})
	source := newSource(server.URL)
	lodash := packageVersion(npmEcosystem, "lodash", "4.17.20")
	lodashES := packageVersion(npmEcosystem, "lodash-es", "4.17.20")

	first := fetchAll(t, source, lodash)
	second := fetchAll(t, source, lodash, lodashES)

	calls := server.batchCalls()
	if len(calls) != 2 || len(calls[1].queries) != 1 || calls[1].queries[0].Package.Name != "lodash-es" {
		t.Errorf("batch requests = %+v, want the second one for lodash-es only", calls)
	}
	if gets := server.recordGets(); len(gets) != 2 {
		t.Errorf("record requests = %v, want each record once", gets)
	}
	if !reflect.DeepEqual(first[lodash], second[lodash]) {
		t.Errorf("cached report = %#v, want %#v", second[lodash], first[lodash])
	}
	if got := vulnerabilityIDs(second[lodashES]); !reflect.DeepEqual(got, []string{"GHSA-29mw-wpgm-hmr9"}) {
		t.Errorf("vulnerabilities of lodash-es = %v, want the shared record", got)
	}
}

func TestFetchVulnerabilitiesQueriesAgainAfterTTL(t *testing.T) {
	tests := []struct {
		name         string
		elapsed      time.Duration
		modified     string
		wantBatches  int
		wantGets     int
		wantSeverity domain.Severity
	}{
		{name: "just before the query TTL", elapsed: queryTTL - time.Nanosecond, modified: changedAt, wantBatches: 1, wantGets: 1},
		{name: "record unchanged", elapsed: queryTTL, modified: modifiedAt, wantBatches: 2, wantGets: 1},
		{name: "record modified since", elapsed: queryTTL, modified: changedAt, wantBatches: 2, wantGets: 2, wantSeverity: domain.SeverityHigh},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := &fakeClock{now: testNow}
			server := startOSV(t, &osvServer{
				ids:     map[string][]string{"npm/pkg@1.0.0": {"GHSA-1"}},
				records: map[string]string{"GHSA-1": `{"id":"GHSA-1"}`},
			})
			source := newSourceWithClock(server.URL, clock)
			pkg := packageVersion(npmEcosystem, "pkg", "1.0.0")

			fetchAll(t, source, pkg)
			clock.advance(tt.elapsed)
			server.setModified("GHSA-1", tt.modified)
			server.setRecord("GHSA-1", `{"id":"GHSA-1","database_specific":{"severity":"HIGH"}}`)
			reports := fetchAll(t, source, pkg)

			if batches := len(server.batchCalls()); batches != tt.wantBatches {
				t.Errorf("batch requests = %d, want %d", batches, tt.wantBatches)
			}
			if gets := len(server.recordGets()); gets != tt.wantGets {
				t.Errorf("record requests = %d, want %d", gets, tt.wantGets)
			}
			want := severityOrUnknown(tt.wantSeverity)
			if got := reports[pkg].Vulnerabilities; len(got) != 1 || got[0].Severity != want {
				t.Errorf("vulnerabilities = %#v, want one with severity %q", got, want)
			}
		})
	}
}

func TestFetchVulnerabilitiesKeepsMissingRecordForNegativeTTL(t *testing.T) {
	tests := []struct {
		name     string
		elapsed  time.Duration
		wantGets int
	}{
		{name: "just before the negative TTL", elapsed: negativeTTL - time.Nanosecond, wantGets: 1},
		{name: "at the negative TTL", elapsed: negativeTTL, wantGets: 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := &fakeClock{now: testNow}
			server := startOSV(t, &osvServer{ids: map[string][]string{"npm/pkg@1.0.0": {"GHSA-gone"}}})
			source := newSourceWithClock(server.URL, clock)
			pkg := packageVersion(npmEcosystem, "pkg", "1.0.0")

			fetchAll(t, source, pkg)
			clock.advance(tt.elapsed)
			reports := fetchAll(t, source, pkg)

			if !errors.Is(reports[pkg].Err, domain.ErrNotFound) {
				t.Errorf("report error = %v, want ErrNotFound", reports[pkg].Err)
			}
			if gets := len(server.recordGets()); gets != tt.wantGets {
				t.Errorf("record requests = %d, want %d", gets, tt.wantGets)
			}
		})
	}
}

func TestFetchVulnerabilitiesDoesNotCacheFailures(t *testing.T) {
	t.Run("failed batch query", func(t *testing.T) {
		server := startOSV(t, &osvServer{batchStatus: http.StatusServiceUnavailable})
		source := newSource(server.URL)
		packages := []domain.PackageVersion{packageVersion(npmEcosystem, "pkg", "1.0.0")}

		_, first := source.FetchVulnerabilities(t.Context(), packages)
		asked := len(server.batchCalls())
		_, second := source.FetchVulnerabilities(t.Context(), packages)

		if !errors.Is(first, domain.ErrNetwork) || !errors.Is(second, domain.ErrNetwork) {
			t.Errorf("errors = %v, %v, want ErrNetwork twice", first, second)
		}
		if again := len(server.batchCalls()) - asked; again != asked {
			t.Errorf("second call made %d batch requests, want %d like the first", again, asked)
		}
	})

	t.Run("failed record", func(t *testing.T) {
		server := startOSV(t, &osvServer{
			ids:          map[string][]string{"npm/pkg@1.0.0": {"GHSA-1"}},
			records:      map[string]string{"GHSA-1": `{}`},
			recordStatus: map[string]int{"GHSA-1": http.StatusInternalServerError},
		})
		source := newSource(server.URL)
		pkg := packageVersion(npmEcosystem, "pkg", "1.0.0")

		fetchAll(t, source, pkg)
		asked := len(server.recordGets())
		reports := fetchAll(t, source, pkg)

		if !errors.Is(reports[pkg].Err, domain.ErrNetwork) {
			t.Errorf("report error = %v, want ErrNetwork", reports[pkg].Err)
		}
		if again := len(server.recordGets()) - asked; again != asked {
			t.Errorf("second call made %d record requests, want %d like the first", again, asked)
		}
	})
}

func fetchAll(t *testing.T, source *osv.Source, packages ...domain.PackageVersion) map[domain.PackageVersion]domain.VulnerabilityReport {
	t.Helper()
	reports, err := source.FetchVulnerabilities(t.Context(), packages)
	if err != nil {
		t.Fatalf("FetchVulnerabilities error = %v", err)
	}
	return reports
}

func severityOrUnknown(severity domain.Severity) domain.Severity {
	if severity == "" {
		return domain.SeverityUnknown
	}
	return severity
}
