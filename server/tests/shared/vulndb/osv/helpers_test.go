package osv_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/vulndb/osv"
)

func startOSV(t *testing.T, s *osvServer) *osvServer {
	t.Helper()
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

func (s *osvServer) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == batchPath:
		s.serveBatch(w, r)
	case strings.HasPrefix(r.URL.Path, recordPathPrefix):
		s.serveRecord(w, strings.TrimPrefix(r.URL.Path, recordPathPrefix))
	default:
		http.NotFound(w, r)
	}
}

func (s *osvServer) serveBatch(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var request wireRequest
	_ = json.Unmarshal(body, &request)
	s.mu.Lock()
	s.batches = append(s.batches, batchCall{
		method:      r.Method,
		contentType: r.Header.Get("Content-Type"),
		body:        string(body),
		queries:     request.Queries,
	})
	s.mu.Unlock()

	if s.batchStatus != 0 || s.batchBody != "" {
		w.WriteHeader(max(s.batchStatus, http.StatusOK))
		_, _ = w.Write([]byte(s.batchBody))
		return
	}
	response := wireResponse{Results: []wireResult{}}
	for _, q := range request.Queries {
		response.Results = append(response.Results, s.answer(q))
	}
	_ = json.NewEncoder(w).Encode(response)
}

func (s *osvServer) answer(q wireQuery) wireResult {
	ids := s.ids[queryKey(q.Package.Ecosystem, q.Package.Name, q.Version)]
	if s.alwaysPaged {
		return wireResult{NextPageToken: "again"}
	}
	if s.pageSize == 0 {
		return wireResult{Vulns: s.vulnRefs(ids)}
	}
	offset, _ := strconv.Atoi(q.PageToken)
	end := min(offset+s.pageSize, len(ids))
	result := wireResult{Vulns: s.vulnRefs(ids[offset:end])}
	if end < len(ids) {
		result.NextPageToken = strconv.Itoa(end)
	}
	return result
}

func (s *osvServer) serveRecord(w http.ResponseWriter, id string) {
	s.mu.Lock()
	s.gets = append(s.gets, id)
	s.inFlight++
	s.maxInFlight = max(s.maxInFlight, s.inFlight)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.inFlight--
		s.mu.Unlock()
	}()

	if s.onRecord != nil {
		s.onRecord()
	}
	time.Sleep(s.recordDelay)
	if status, ok := s.recordStatus[id]; ok {
		w.WriteHeader(status)
	}
	s.mu.Lock()
	body, ok := s.records[id]
	s.mu.Unlock()
	if ok {
		_, _ = w.Write([]byte(body))
		return
	}
	fixture, err := os.ReadFile(filepath.Join(recordFixtures, id+".json"))
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_, _ = w.Write(fixture)
}

func (s *osvServer) batchCalls() []batchCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]batchCall{}, s.batches...)
}

func (s *osvServer) recordGets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.gets...)
}

func (instantClock) Now() time.Time {
	return time.Now()
}

func (instantClock) Sleep(ctx context.Context, _ time.Duration) error {
	return ctx.Err()
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newSource(baseURL string) *osv.Source {
	return newSourceWithClock(baseURL, &fakeClock{now: testNow})
}

func newSourceWithClock(baseURL string, clock *fakeClock) *osv.Source {
	httpConfig := httpclient.DefaultConfig(testUserAgent, slog.New(slog.DiscardHandler))
	httpConfig.Clock = instantClock{}
	cfg := osv.DefaultConfig(httpclient.New(httpConfig), testEcosystems)
	cfg.BaseURL = baseURL
	cfg.Queries.Clock = clock
	cfg.Records.Clock = clock
	return osv.New(cfg)
}

func fetchReport(t *testing.T, server *osvServer, pkg domain.PackageVersion) domain.VulnerabilityReport {
	t.Helper()
	reports, err := newSource(server.URL).FetchVulnerabilities(t.Context(), []domain.PackageVersion{pkg})
	if err != nil {
		t.Fatalf("FetchVulnerabilities error = %v", err)
	}
	report := reports[pkg]
	if report.Err != nil {
		t.Fatalf("report error = %v", report.Err)
	}
	return report
}

func packageVersion(ecosystem domain.Ecosystem, name, version string) domain.PackageVersion {
	return domain.PackageVersion{Package: domain.Package{Ecosystem: ecosystem, Name: name}, Version: version}
}

func queryKey(ecosystem, name, version string) string {
	return ecosystem + "/" + name + "@" + version
}

func (s *osvServer) vulnRefs(ids []string) []wireVuln {
	s.mu.Lock()
	defer s.mu.Unlock()
	refs := []wireVuln{}
	for _, id := range ids {
		modified, ok := s.modified[id]
		if !ok {
			modified = modifiedAt
		}
		refs = append(refs, wireVuln{ID: id, Modified: modified})
	}
	return refs
}

func (s *osvServer) setRecord(id, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[id] = body
}

func (s *osvServer) setModified(id, modified string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.modified = map[string]string{id: modified}
}

func syntheticRecord(id string, aliases ...string) string {
	list, _ := json.Marshal(aliases)
	return fmt.Sprintf(`{"id":%q,"aliases":%s,"affected":[{"package":{"ecosystem":"npm","name":"pkg"},`+
		`"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`, id, list, syntheticFixedVersion)
}

func syntheticVulnerability(id string, aliases ...string) domain.Vulnerability {
	return domain.Vulnerability{
		ID:       id,
		Aliases:  append([]string{}, aliases...),
		Severity: domain.SeverityUnknown,
		AffectedRanges: []domain.AffectedRange{{Events: []domain.RangeEvent{
			{Kind: domain.RangeEventKindIntroduced},
			{Kind: domain.RangeEventKindFixed, Version: syntheticFixedVersion},
		}}},
		AffectedVersions: []string{},
		References:       []string{},
		Page:             "https://osv.dev/vulnerability/" + id,
	}
}

func goldenJSON(t *testing.T, reports map[domain.PackageVersion]domain.VulnerabilityReport) []byte {
	t.Helper()
	view := map[string]goldenReport{}
	for pkg, report := range reports {
		entry := goldenReport{Vulnerabilities: report.Vulnerabilities}
		if report.Err != nil {
			entry.Err = report.Err.Error()
		}
		view[queryKey(string(pkg.Package.Ecosystem), pkg.Package.Name, pkg.Version)] = entry
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(view); err != nil {
		t.Fatalf("encode golden view: %v", err)
	}
	return out.Bytes()
}
