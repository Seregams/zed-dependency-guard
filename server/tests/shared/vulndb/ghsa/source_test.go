package ghsa_test

import (
	"errors"
	"net/http"
	"reflect"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func TestFetchVulnerabilitiesMatchesVersionRanges(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    []string
	}{
		{name: "inside one line of every advisory", version: "8.5.11", want: []string{"GHSA-aaaa-aaaa-aaaa"}},
		{name: "the fixed version is unaffected", version: "8.5.13", want: []string{}},
		{name: "an upper bound of a later line leaves the fix of an earlier one alone", version: "8.2.35", want: []string{"GHSA-aaaa-aaaa-aaaa"}},
		{name: "below the fixes of the lowest line", version: "8.2.34", want: []string{"GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"}},
		{name: "a line opens at its first release", version: "8.3.0", want: []string{"GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"}},
		{name: "the last release of a line is not past the line", version: "8.3.36", want: []string{"GHSA-aaaa-aaaa-aaaa"}},
		{name: "a hyphen range includes its end", version: "8.0.29", want: []string{"GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb", "GHSA-cccc-cccc-cccc"}},
		{name: "past the end of a hyphen range", version: "8.0.30", want: []string{"GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"}},
		{name: "the second hyphen range holds on its own", version: "8.1.19", want: []string{"GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb", "GHSA-cccc-cccc-cccc"}},
		{name: "an exclusive lower bound leaves its version alone", version: "8.1.0", want: []string{"GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb", "GHSA-cccc-cccc-cccc"}},
		{name: "an inclusive upper bound covers its version", version: "8.1.5", want: []string{"GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb", "GHSA-cccc-cccc-cccc", "GHSA-eeee-eeee-eeee"}},
		{name: "a bare version names that release alone", version: "8.2.12", want: []string{"GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb", "GHSA-dddd-dddd-dddd"}},
		{name: "a withdrawn advisory does not count", version: "8.6.0", want: []string{}},
	}

	server := startServer(t, &advisoryServer{pages: onePage(t, advisoriesFile)})
	source := newSource(t, server)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := fetchOne(t, source, domain.PackageVersion{Package: php, Version: tt.version})

			if report.Err != nil {
				t.Fatalf("report error = %v", report.Err)
			}
			if got := idsOf(report.Vulnerabilities); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("vulnerabilities of %s = %v, want %v", tt.version, got, tt.want)
			}
		})
	}
}

func TestFetchVulnerabilitiesTranslatesAdvisories(t *testing.T) {
	tests := []struct {
		name    string
		version string
		id      string
		want    domain.Vulnerability
	}{
		{
			name:    "ranges of several lines with a CVE",
			version: "8.3.0",
			id:      "GHSA-aaaa-aaaa-aaaa",
			want: domain.Vulnerability{
				ID:       "GHSA-aaaa-aaaa-aaaa",
				Aliases:  []string{"CVE-2026-0001"},
				Summary:  "Request smuggling in every maintained line",
				Severity: domain.SeverityCritical,
				AffectedRanges: []domain.AffectedRange{
					{Events: []domain.RangeEvent{{Kind: domain.RangeEventKindIntroduced}, {Kind: domain.RangeEventKindFixed, Version: "8.2.36"}}},
					{Events: []domain.RangeEvent{{Kind: domain.RangeEventKindIntroduced, Version: "8.3.0"}, {Kind: domain.RangeEventKindFixed, Version: "8.3.37"}}},
					{Events: []domain.RangeEvent{{Kind: domain.RangeEventKindIntroduced, Version: "8.4.0"}, {Kind: domain.RangeEventKindFixed, Version: "8.4.28"}}},
					{Events: []domain.RangeEvent{{Kind: domain.RangeEventKindIntroduced, Version: "8.5.0"}, {Kind: domain.RangeEventKindFixed, Version: "8.5.13"}}},
				},
				AffectedVersions: []string{},
				References:       []string{"https://github.com/php/php-src/security/advisories/GHSA-aaaa-aaaa-aaaa"},
				Page:             "https://github.com/php/php-src/security/advisories/GHSA-aaaa-aaaa-aaaa",
			},
		},
		{
			name:    "upper bounds of later lines open at the start of their line",
			version: "8.3.0",
			id:      "GHSA-bbbb-bbbb-bbbb",
			want: domain.Vulnerability{
				ID:       "GHSA-bbbb-bbbb-bbbb",
				Aliases:  []string{},
				Summary:  "Fixes written as upper bounds of each line",
				Severity: domain.SeverityHigh,
				AffectedRanges: []domain.AffectedRange{
					{Events: []domain.RangeEvent{{Kind: domain.RangeEventKindIntroduced}, {Kind: domain.RangeEventKindFixed, Version: "8.2.35"}}},
					{Events: []domain.RangeEvent{{Kind: domain.RangeEventKindIntroduced, Version: "8.3.0"}, {Kind: domain.RangeEventKindFixed, Version: "8.3.36"}}},
					{Events: []domain.RangeEvent{{Kind: domain.RangeEventKindIntroduced, Version: "8.4.0"}, {Kind: domain.RangeEventKindFixed, Version: "8.4.27"}}},
				},
				AffectedVersions: []string{},
				References:       []string{"https://github.com/php/php-src/security/advisories/GHSA-bbbb-bbbb-bbbb"},
				Page:             "https://github.com/php/php-src/security/advisories/GHSA-bbbb-bbbb-bbbb",
			},
		},
		{
			name:    "a single release, without severity aliases",
			version: "8.2.12",
			id:      "GHSA-dddd-dddd-dddd",
			want: domain.Vulnerability{
				ID:               "GHSA-dddd-dddd-dddd",
				Aliases:          []string{},
				Summary:          "One release only",
				Severity:         domain.SeverityLow,
				AffectedRanges:   []domain.AffectedRange{},
				AffectedVersions: []string{"8.2.12"},
				References:       []string{"https://github.com/php/php-src/security/advisories/GHSA-dddd-dddd-dddd"},
				Page:             "https://github.com/php/php-src/security/advisories/GHSA-dddd-dddd-dddd",
			},
		},
		{
			name:    "hyphen ranges and an alias only among identifiers",
			version: "8.0.0",
			id:      "GHSA-cccc-cccc-cccc",
			want: domain.Vulnerability{
				ID:       "GHSA-cccc-cccc-cccc",
				Aliases:  []string{"CVE-2023-0003"},
				Summary:  "Hyphen ranges, one of which holds",
				Severity: domain.SeverityMedium,
				AffectedRanges: []domain.AffectedRange{
					{Events: []domain.RangeEvent{{Kind: domain.RangeEventKindIntroduced, Version: "8.0.0"}, {Kind: domain.RangeEventKindLastAffected, Version: "8.0.29"}}},
					{Events: []domain.RangeEvent{{Kind: domain.RangeEventKindIntroduced, Version: "8.1.0"}, {Kind: domain.RangeEventKindLastAffected, Version: "8.1.19"}}},
				},
				AffectedVersions: []string{},
				References:       []string{"https://github.com/php/php-src/security/advisories/GHSA-cccc-cccc-cccc"},
				Page:             "https://github.com/php/php-src/security/advisories/GHSA-cccc-cccc-cccc",
			},
		},
		{
			name:    "no severity",
			version: "8.1.5",
			id:      "GHSA-eeee-eeee-eeee",
			want: domain.Vulnerability{
				ID:       "GHSA-eeee-eeee-eeee",
				Aliases:  []string{},
				Summary:  "Exclusive lower bound, inclusive upper bound",
				Severity: domain.SeverityUnknown,
				AffectedRanges: []domain.AffectedRange{
					{Events: []domain.RangeEvent{{Kind: domain.RangeEventKindIntroduced, Version: "8.1.0"}, {Kind: domain.RangeEventKindLastAffected, Version: "8.1.5"}}},
				},
				AffectedVersions: []string{},
				References:       []string{"https://github.com/php/php-src/security/advisories/GHSA-eeee-eeee-eeee"},
				Page:             "https://github.com/php/php-src/security/advisories/GHSA-eeee-eeee-eeee",
			},
		},
	}

	server := startServer(t, &advisoryServer{pages: onePage(t, advisoriesFile)})
	source := newSource(t, server)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := fetchOne(t, source, domain.PackageVersion{Package: php, Version: tt.version})

			for _, vuln := range report.Vulnerabilities {
				if vuln.ID == tt.id {
					if !reflect.DeepEqual(vuln, tt.want) {
						t.Errorf("vulnerability =\n%+v\nwant\n%+v", vuln, tt.want)
					}
					return
				}
			}
			t.Fatalf("%s is not among %v", tt.id, idsOf(report.Vulnerabilities))
		})
	}
}

func TestFetchVulnerabilitiesAsksGitHub(t *testing.T) {
	server := startServer(t, &advisoryServer{pages: onePage(t, advisoriesFile)})
	source := newSource(t, server)

	fetchOne(t, source, domain.PackageVersion{Package: php, Version: "8.5.11"})
	fetchOne(t, source, domain.PackageVersion{Package: php, Version: "8.4.1"})

	requests := server.requests()
	if len(requests) != 1 {
		t.Fatalf("requests = %d, want 1: the advisories of a repository are cached", len(requests))
	}
	got := requests[0]
	if got.URL.Path != advisoriesPath || got.URL.RawQuery != advisoriesQuery {
		t.Errorf("request = %s?%s, want %s?%s", got.URL.Path, got.URL.RawQuery, advisoriesPath, advisoriesQuery)
	}
	if got.Header.Get("Accept") != acceptValue || got.Header.Get("X-GitHub-Api-Version") != apiVersionValue {
		t.Errorf("headers = %v, want Accept %q and X-GitHub-Api-Version %q", got.Header, acceptValue, apiVersionValue)
	}
}

func TestFetchVulnerabilitiesFollowsPages(t *testing.T) {
	tests := []struct {
		name      string
		link      func(serverURL string) string
		wantIDs   []string
		wantClass error
	}{
		{
			name: "next page on the same host",
			link: func(serverURL string) string {
				return "<" + serverURL + advisoriesPath + "?" + secondPageCursor + `>; rel="next"`
			},
			wantIDs: []string{"GHSA-aaaa-aaaa-aaaa", "GHSA-gggg-gggg-gggg"},
		},
		{
			name: "next page on another host",
			link: func(string) string {
				return `<https://attacker.example/repos/php/php-src/security-advisories?after=x>; rel="next"`
			},
			wantClass: domain.ErrParse,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startServer(t, &advisoryServer{pages: map[string]string{
				advisoriesQuery:  readFixture(t, advisoriesFile),
				secondPageCursor: readFixture(t, secondPageFile),
			}})
			server.nextLink = map[string]string{advisoriesQuery: tt.link(server.URL)}
			source := newSource(t, server)
			pv := domain.PackageVersion{Package: php, Version: "8.5.11"}

			reports, err := source.FetchVulnerabilities(t.Context(), []domain.PackageVersion{pv})

			if tt.wantClass != nil {
				if !errors.Is(err, tt.wantClass) {
					t.Fatalf("FetchVulnerabilities error = %v, want %v", err, tt.wantClass)
				}
				return
			}
			if err != nil {
				t.Fatalf("FetchVulnerabilities error = %v", err)
			}
			if got := idsOf(reports[pv].Vulnerabilities); !reflect.DeepEqual(got, tt.wantIDs) {
				t.Errorf("vulnerabilities = %v, want %v", got, tt.wantIDs)
			}
		})
	}
}

func TestFetchVulnerabilitiesReportsWhatItCannotCheck(t *testing.T) {
	tests := []struct {
		name          string
		server        func(t *testing.T) *advisoryServer
		packages      []domain.PackageVersion
		wantCallClass error
		wantReports   map[domain.PackageVersion]error
	}{
		{
			name:     "a package without a repository",
			server:   func(t *testing.T) *advisoryServer { return &advisoryServer{pages: onePage(t, advisoriesFile)} },
			packages: []domain.PackageVersion{{Package: unknown, Version: "1.0.0"}, {Package: php, Version: "8.5.13"}},
			wantReports: map[domain.PackageVersion]error{
				{Package: unknown, Version: "1.0.0"}: errors.ErrUnsupported,
				{Package: php, Version: "8.5.13"}:    nil,
			},
		},
		{
			name:        "no version",
			server:      func(t *testing.T) *advisoryServer { return &advisoryServer{pages: onePage(t, advisoriesFile)} },
			packages:    []domain.PackageVersion{{Package: php}},
			wantReports: map[domain.PackageVersion]error{{Package: php}: errors.ErrUnsupported},
		},
		{
			name:        "an advisory with a range that cannot be read",
			server:      func(t *testing.T) *advisoryServer { return &advisoryServer{pages: onePage(t, malformedFile)} },
			packages:    []domain.PackageVersion{{Package: php, Version: "8.5.11"}},
			wantReports: map[domain.PackageVersion]error{{Package: php, Version: "8.5.11"}: domain.ErrParse},
		},
		{
			name:          "GitHub fails",
			server:        func(*testing.T) *advisoryServer { return &advisoryServer{status: http.StatusInternalServerError} },
			packages:      []domain.PackageVersion{{Package: php, Version: "8.5.11"}},
			wantCallClass: domain.ErrNetwork,
		},
		{
			name:          "the rate limit is used up",
			server:        func(*testing.T) *advisoryServer { return &advisoryServer{status: http.StatusTooManyRequests} },
			packages:      []domain.PackageVersion{{Package: php, Version: "8.5.11"}},
			wantCallClass: domain.ErrRateLimited,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := newSource(t, startServer(t, tt.server(t)))

			reports, err := source.FetchVulnerabilities(t.Context(), tt.packages)

			if tt.wantCallClass != nil {
				if !errors.Is(err, tt.wantCallClass) {
					t.Fatalf("FetchVulnerabilities error = %v, want %v", err, tt.wantCallClass)
				}
				return
			}
			if err != nil {
				t.Fatalf("FetchVulnerabilities error = %v", err)
			}
			for pv, wantErr := range tt.wantReports {
				report := reports[pv]
				if (wantErr == nil) != (report.Err == nil) || (wantErr != nil && !errors.Is(report.Err, wantErr)) {
					t.Errorf("report of %v error = %v, want %v", pv, report.Err, wantErr)
				}
				if report.Err != nil && len(report.Vulnerabilities) != 0 {
					t.Errorf("failed report of %v lists %v", pv, idsOf(report.Vulnerabilities))
				}
			}
		})
	}
}
