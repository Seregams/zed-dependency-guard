package osv_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func TestFetchVulnerabilitiesSendsBatchQuery(t *testing.T) {
	server := startOSV(t, &osvServer{
		ids: map[string][]string{
			"npm/lodash@4.17.20":    {"GHSA-29mw-wpgm-hmr9"},
			"npm/lodash-es@4.17.20": {"GHSA-29mw-wpgm-hmr9"},
		},
	})
	lodash := packageVersion(npmEcosystem, "lodash", "4.17.20")
	lodashES := packageVersion(npmEcosystem, "lodash-es", "4.17.20")

	reports, err := newSource(server.URL+"/").FetchVulnerabilities(t.Context(), []domain.PackageVersion{lodash, lodashES, lodash})
	if err != nil {
		t.Fatalf("FetchVulnerabilities error = %v", err)
	}

	calls := server.batchCalls()
	if len(calls) != 1 {
		t.Fatalf("batch requests = %d, want 1", len(calls))
	}
	if calls[0].method != http.MethodPost || calls[0].contentType != "application/json" {
		t.Errorf("batch request = %s with Content-Type %q, want POST with application/json", calls[0].method, calls[0].contentType)
	}
	wantQueries := []wireQuery{
		{Package: wirePackage{Name: "lodash", Ecosystem: "npm"}, Version: "4.17.20"},
		{Package: wirePackage{Name: "lodash-es", Ecosystem: "npm"}, Version: "4.17.20"},
	}
	if !reflect.DeepEqual(calls[0].queries, wantQueries) {
		t.Errorf("queries = %#v, want %#v", calls[0].queries, wantQueries)
	}
	if strings.Contains(calls[0].body, "page_token") {
		t.Errorf("first request carries a page token: %s", calls[0].body)
	}
	if gets := server.recordGets(); !reflect.DeepEqual(gets, []string{"GHSA-29mw-wpgm-hmr9"}) {
		t.Errorf("record requests = %v, want the shared record once", gets)
	}
	if len(reports) != 2 || len(reports[lodash].Vulnerabilities) != 1 || len(reports[lodashES].Vulnerabilities) != 1 {
		t.Errorf("reports = %#v, want one vulnerability for each package", reports)
	}
}

func TestFetchVulnerabilitiesReportsUnsupportedPackages(t *testing.T) {
	tests := []struct {
		name        string
		packages    []domain.PackageVersion
		unsupported []domain.PackageVersion
		wantBatches int
	}{
		{
			name: "ecosystem OSV is not configured for and a package without a version",
			packages: []domain.PackageVersion{
				packageVersion(unknownEcosystem, "serde", "1.0.0"),
				packageVersion(npmEcosystem, "pkg", ""),
				packageVersion(npmEcosystem, "pkg", "1.0.0"),
			},
			unsupported: []domain.PackageVersion{
				packageVersion(unknownEcosystem, "serde", "1.0.0"),
				packageVersion(npmEcosystem, "pkg", ""),
			},
			wantBatches: 1,
		},
		{
			name:        "nothing left to ask",
			packages:    []domain.PackageVersion{packageVersion(unknownEcosystem, "serde", "1.0.0")},
			unsupported: []domain.PackageVersion{packageVersion(unknownEcosystem, "serde", "1.0.0")},
		},
		{
			name:     "no packages",
			packages: []domain.PackageVersion{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startOSV(t, &osvServer{})

			reports, err := newSource(server.URL).FetchVulnerabilities(t.Context(), tt.packages)
			if err != nil {
				t.Fatalf("FetchVulnerabilities error = %v", err)
			}

			if len(reports) != len(tt.packages) {
				t.Errorf("reports = %d, want %d", len(reports), len(tt.packages))
			}
			for _, pkg := range tt.unsupported {
				report := reports[pkg]
				if !errors.Is(report.Err, errors.ErrUnsupported) || report.Vulnerabilities == nil || len(report.Vulnerabilities) != 0 {
					t.Errorf("report of %v = %#v, want ErrUnsupported and no vulnerabilities", pkg, report)
				}
			}
			if batches := len(server.batchCalls()); batches != tt.wantBatches {
				t.Errorf("batch requests = %d, want %d", batches, tt.wantBatches)
			}
		})
	}
}

func TestFetchVulnerabilitiesSplitsLargeBatches(t *testing.T) {
	server := startOSV(t, &osvServer{})
	packages := []domain.PackageVersion{}
	for i := range maxQueriesPerBatch + 1 {
		packages = append(packages, packageVersion(npmEcosystem, fmt.Sprintf("pkg-%d", i), "1.0.0"))
	}

	reports, err := newSource(server.URL).FetchVulnerabilities(t.Context(), packages)
	if err != nil {
		t.Fatalf("FetchVulnerabilities error = %v", err)
	}

	sizes := []int{}
	for _, call := range server.batchCalls() {
		sizes = append(sizes, len(call.queries))
	}
	if !reflect.DeepEqual(sizes, []int{maxQueriesPerBatch, 1}) {
		t.Errorf("batch sizes = %v, want [%d 1]", sizes, maxQueriesPerBatch)
	}
	if len(reports) != len(packages) {
		t.Errorf("reports = %d, want %d", len(reports), len(packages))
	}
}

func TestFetchVulnerabilitiesFollowsPageTokens(t *testing.T) {
	records := map[string]string{}
	paged := []string{"GHSA-1", "GHSA-2", "GHSA-3", "GHSA-4", "GHSA-5"}
	for _, id := range append(paged, "GHSA-9") {
		records[id] = syntheticRecord(id)
	}
	server := startOSV(t, &osvServer{
		ids:      map[string][]string{"npm/many@1.0.0": paged, "npm/few@1.0.0": {"GHSA-9"}},
		pageSize: 2,
		records:  records,
	})
	many := packageVersion(npmEcosystem, "many", "1.0.0")
	few := packageVersion(npmEcosystem, "few", "1.0.0")

	reports, err := newSource(server.URL).FetchVulnerabilities(t.Context(), []domain.PackageVersion{many, few})
	if err != nil {
		t.Fatalf("FetchVulnerabilities error = %v", err)
	}

	asked := []string{}
	for _, call := range server.batchCalls() {
		for _, q := range call.queries {
			asked = append(asked, q.Package.Name+"#"+q.PageToken)
		}
		asked = append(asked, "|")
	}
	if want := []string{"many#", "few#", "|", "many#2", "|", "many#4", "|"}; !reflect.DeepEqual(asked, want) {
		t.Errorf("queries = %v, want %v", asked, want)
	}
	if got := vulnerabilityIDs(reports[many]); !reflect.DeepEqual(got, paged) {
		t.Errorf("vulnerabilities of many = %v, want %v", got, paged)
	}
	if got := vulnerabilityIDs(reports[few]); !reflect.DeepEqual(got, []string{"GHSA-9"}) {
		t.Errorf("vulnerabilities of few = %v, want [GHSA-9]", got)
	}
}

func TestFetchVulnerabilitiesGivesUpOnEndlessPaging(t *testing.T) {
	server := startOSV(t, &osvServer{alwaysPaged: true})

	reports, err := newSource(server.URL).FetchVulnerabilities(t.Context(),
		[]domain.PackageVersion{packageVersion(npmEcosystem, "pkg", "1.0.0")})

	if !errors.Is(err, domain.ErrParse) || reports != nil {
		t.Errorf("FetchVulnerabilities = %v, %v, want ErrParse and no reports", reports, err)
	}
	if batches := len(server.batchCalls()); batches != maxBatchPages {
		t.Errorf("batch requests = %d, want %d", batches, maxBatchPages)
	}
}

func TestFetchVulnerabilitiesFailsOnBrokenBatch(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		wantClass error
	}{
		{name: "server error", status: http.StatusInternalServerError, wantClass: domain.ErrNetwork},
		{name: "rate limited", status: http.StatusTooManyRequests, wantClass: domain.ErrRateLimited},
		{name: "bad request", status: http.StatusBadRequest, body: `{"code":3,"message":"Invalid query."}`, wantClass: domain.ErrNetwork},
		{name: "not JSON", body: `<html>proxy login</html>`, wantClass: domain.ErrParse},
		{name: "fewer results than queries", body: `{"results":[]}`, wantClass: domain.ErrParse},
		{name: "vulnerability without an id", body: `{"results":[{"vulns":[{"modified":"` + modifiedAt + `"}]}]}`, wantClass: domain.ErrParse},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startOSV(t, &osvServer{batchStatus: tt.status, batchBody: tt.body})

			reports, err := newSource(server.URL).FetchVulnerabilities(t.Context(),
				[]domain.PackageVersion{packageVersion(npmEcosystem, "pkg", "1.0.0")})

			if !errors.Is(err, tt.wantClass) || reports != nil {
				t.Errorf("FetchVulnerabilities = %v, %v, want %v and no reports", reports, err, tt.wantClass)
			}
			if gets := server.recordGets(); len(gets) != 0 {
				t.Errorf("record requests = %v, want none", gets)
			}
		})
	}
}

func TestFetchVulnerabilitiesReportsUnreadableRecordsPerPackage(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		wantClass error
	}{
		{name: "not found", status: http.StatusNotFound, body: `{"code":5,"message":"Bug not found."}`, wantClass: domain.ErrNotFound},
		{name: "server error", status: http.StatusInternalServerError, body: `{}`, wantClass: domain.ErrNetwork},
		{name: "not JSON", body: `<html></html>`, wantClass: domain.ErrParse},
		{name: "record without an id", body: `{"summary":"Prototype pollution"}`, wantClass: domain.ErrParse},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startOSV(t, &osvServer{
				ids:          map[string][]string{"npm/fine@1.0.0": {"GHSA-1"}, "npm/broken@1.0.0": {"GHSA-1", "GHSA-2"}},
				records:      map[string]string{"GHSA-1": syntheticRecord("GHSA-1"), "GHSA-2": tt.body},
				recordStatus: map[string]int{"GHSA-2": max(tt.status, http.StatusOK)},
			})
			fine := packageVersion(npmEcosystem, "fine", "1.0.0")
			broken := packageVersion(npmEcosystem, "broken", "1.0.0")

			reports, err := newSource(server.URL).FetchVulnerabilities(t.Context(), []domain.PackageVersion{fine, broken})
			if err != nil {
				t.Fatalf("FetchVulnerabilities error = %v", err)
			}

			if report := reports[broken]; !errors.Is(report.Err, tt.wantClass) || report.Vulnerabilities == nil || len(report.Vulnerabilities) != 0 {
				t.Errorf("report of broken = %#v, want %v and no vulnerabilities", report, tt.wantClass)
			}
			if report := reports[fine]; report.Err != nil || !reflect.DeepEqual(vulnerabilityIDs(report), []string{"GHSA-1"}) {
				t.Errorf("report of fine = %#v, want GHSA-1", report)
			}
		})
	}
}

func TestFetchVulnerabilitiesLimitsConcurrentRecordReads(t *testing.T) {
	ids := []string{}
	records := map[string]string{}
	for i := range 3 * maxConcurrentRecordGets {
		id := fmt.Sprintf("GHSA-%02d", i)
		ids = append(ids, id)
		records[id] = syntheticRecord(id)
	}
	server := startOSV(t, &osvServer{
		ids:         map[string][]string{"npm/pkg@1.0.0": ids},
		records:     records,
		recordDelay: slowRecordDelay,
	})

	report := fetchReport(t, server, packageVersion(npmEcosystem, "pkg", "1.0.0"))

	if got := vulnerabilityIDs(report); !reflect.DeepEqual(got, ids) {
		t.Errorf("vulnerabilities = %v, want %v", got, ids)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.maxInFlight > maxConcurrentRecordGets {
		t.Errorf("records read at once = %d, want at most %d", server.maxInFlight, maxConcurrentRecordGets)
	}
}

func TestFetchVulnerabilitiesStopsWhenContextIsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	server := startOSV(t, &osvServer{
		ids:      map[string][]string{"npm/pkg@1.0.0": {"GHSA-1"}},
		records:  map[string]string{"GHSA-1": syntheticRecord("GHSA-1")},
		onRecord: cancel,
	})

	reports, err := newSource(server.URL).FetchVulnerabilities(ctx, []domain.PackageVersion{packageVersion(npmEcosystem, "pkg", "1.0.0")})

	if !errors.Is(err, context.Canceled) || reports != nil {
		t.Errorf("FetchVulnerabilities = %v, %v, want context.Canceled and no reports", reports, err)
	}
}

func vulnerabilityIDs(report domain.VulnerabilityReport) []string {
	ids := []string{}
	for _, vuln := range report.Vulnerabilities {
		ids = append(ids, vuln.ID)
	}
	return slices.Sorted(slices.Values(ids))
}
