package ghsa_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/languages/php/versioning"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/vulndb/ghsa"
)

func startServer(t *testing.T, s *advisoryServer) *advisoryServer {
	t.Helper()
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

func (s *advisoryServer) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requested = append(s.requested, r.Clone(r.Context()))
	s.mu.Unlock()

	body, ok := s.pages[r.URL.RawQuery]
	switch {
	case s.status != 0:
		w.WriteHeader(s.status)
		return
	case r.URL.Path != advisoriesPath || !ok:
		http.NotFound(w, r)
		return
	}
	if link, ok := s.nextLink[r.URL.RawQuery]; ok {
		w.Header().Set("Link", link)
	}
	_, _ = w.Write([]byte(body))
}

func (s *advisoryServer) requests() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*http.Request{}, s.requested...)
}

func newSource(t *testing.T, server *advisoryServer) *ghsa.Source {
	t.Helper()
	clientConfig := httpclient.DefaultConfig(testUserAgent, slog.New(slog.DiscardHandler))
	clientConfig.MaxAttempts = 1
	cfg := ghsa.DefaultConfig(httpclient.New(clientConfig),
		map[domain.Package]string{php: phpRepository},
		map[domain.Ecosystem]domain.VersionScheme{packagist: versioning.Composer()},
	)
	cfg.BaseURL = server.URL
	return ghsa.New(cfg)
}

func readFixture(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return string(data)
}

func onePage(t *testing.T, path string) map[string]string {
	t.Helper()
	return map[string]string{advisoriesQuery: readFixture(t, path)}
}

func idsOf(vulns []domain.Vulnerability) []string {
	ids := []string{}
	for _, vuln := range vulns {
		ids = append(ids, vuln.ID)
	}
	return ids
}

func fetchOne(t *testing.T, source *ghsa.Source, pv domain.PackageVersion) domain.VulnerabilityReport {
	t.Helper()
	reports, err := source.FetchVulnerabilities(t.Context(), []domain.PackageVersion{pv})
	if err != nil {
		t.Fatalf("FetchVulnerabilities error = %v", err)
	}
	report, ok := reports[pv]
	if !ok {
		t.Fatalf("no report for %v in %v", pv, reports)
	}
	return report
}
