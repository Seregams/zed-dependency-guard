package lsp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/document"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/composer"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/npm"
	"github.com/Seregams/zed-dependency-guard/server/internal/lockfile"
	"github.com/Seregams/zed-dependency-guard/server/internal/lsp"
	"github.com/Seregams/zed-dependency-guard/server/internal/versioning"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

func startSession(t *testing.T, ecosystems ...analysis.Ecosystem) *session {
	t.Helper()
	return startSessionWith(t, sessionOptions{lookups: noLookups{}, registry: testRegistry, ecosystems: ecosystems})
}

func startSessionWithClock(t *testing.T, lookups analysis.Clock, ecosystems ...analysis.Ecosystem) *session {
	t.Helper()
	return startSessionWith(t, sessionOptions{lookups: lookups, registry: testRegistry, ecosystems: ecosystems})
}

func startSessionWith(t *testing.T, opts sessionOptions) *session {
	t.Helper()

	serverSide, clientSide := net.Pipe()
	if err := clientSide.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatalf("set pipe deadline: %v", err)
	}
	t.Cleanup(func() { clientSide.Close() })

	s := &session{
		client:    lspclient.New(clientSide, clientSide),
		conn:      clientSide,
		documents: document.NewStore(),
		done:      make(chan runResult, 1),
	}
	if opts.vulnerabilities == nil {
		opts.vulnerabilities = knownVulnerabilities{}
	}
	cfg := analysis.DefaultConfig(slog.New(slog.DiscardHandler), append([]analysis.Ecosystem{
		{Parser: npm.ManifestParser{}, Registry: opts.registry, Versions: versioning.NPM(), Lockfiles: npmLockfiles(), Vulnerabilities: opts.vulnerabilities},
		{
			Parser: composer.ManifestParser{}, Registry: opts.registry, Versions: versioning.NPM(), Lockfiles: noLockfiles{},
			Vulnerabilities: opts.vulnerabilities, Runtimes: opts.runtimes,
		},
	}, opts.ecosystems...))
	cfg.Clock = opts.lookups
	cfg.NotifyInterval = testNotifyInterval
	server := lsp.New(lsp.Config{
		Version:   "test",
		Logger:    slog.New(slog.DiscardHandler),
		Documents: s.documents,
		Analysis:  cfg,
		Clock:     fixedClock{},
	})
	go func() {
		code, err := server.Run(context.Background(), serverSide)
		s.done <- runResult{code: code, err: err}
	}()
	return s
}

func (s *session) mustCall(t *testing.T, method string, params any) lspclient.Message {
	t.Helper()
	resp, err := s.client.Call(method, params)
	if err != nil {
		t.Fatalf("call %s: %v", method, err)
	}
	if resp.Error != nil {
		t.Fatalf("call %s: unexpected error %d %q", method, resp.Error.Code, resp.Error.Message)
	}
	return resp
}

func (s *session) mustSend(t *testing.T, method string, params any) int {
	t.Helper()
	id, err := s.client.Send(method, params)
	if err != nil {
		t.Fatalf("send %s: %v", method, err)
	}
	return id
}

func (s *session) mustWaitResponse(t *testing.T, id int) lspclient.Message {
	t.Helper()
	resp, err := s.client.WaitResponse(id)
	if err != nil {
		t.Fatalf("wait for response %d: %v", id, err)
	}
	return resp
}

// waitPreempted returns once the server has passed every message sent so far to its preempter, even
// while a handler blocks the message queue. The server reads one message, hands it to the preempter
// and only then reads the next, and a write to the pipe returns only once read: so the second of two
// more messages is read only after the preempter has finished with everything sent before.
func (s *session) waitPreempted(t *testing.T) {
	t.Helper()
	for range 2 {
		s.mustNotify(t, "$/cancelRequest", map[string]any{"id": "barrier"})
	}
}

func (s *session) mustNotify(t *testing.T, method string, params any) {
	t.Helper()
	if err := s.client.Notify(method, params); err != nil {
		t.Fatalf("notify %s: %v", method, err)
	}
}

func (s *session) waitExit(t *testing.T) runResult {
	t.Helper()
	select {
	case result := <-s.done:
		return result
	case <-time.After(testTimeout):
		t.Fatal("server did not stop")
		return runResult{}
	}
}

// waitProcessed returns once the server has handled every message sent so far: messages are handled
// in order, so the error reply to an unknown request comes only after all earlier notifications.
func (s *session) waitProcessed(t *testing.T) {
	t.Helper()
	resp, err := s.client.Call("dependencyGuard/test/barrier", nil)
	if err != nil {
		t.Fatalf("barrier request: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != codeMethodNotFound {
		t.Fatalf("barrier request: want method-not-found error, got %+v", resp)
	}
}

func initializeStep() step {
	return step{method: "initialize", params: lspclient.InitializeParams()}
}

func shutdownStep() step {
	return step{method: "shutdown"}
}

func npmLockfiles() *npm.LockfileResolver {
	return npm.NewLockfileResolver(
		lockfile.NewReader(lockfile.NewParser(npm.Ecosystem), cache.New[domain.InstalledPackages](cache.DefaultConfig())),
	)
}

func (noLockfiles) LockfileNames() []string {
	return []string{"composer.lock"}
}

func (noLockfiles) Resolve(context.Context, domain.Manifest) (domain.Resolution, error) {
	return domain.Resolution{
		Status:    domain.LockfileStatusMissing,
		Lockfiles: []string{},
		Installed: domain.InstalledPackages{All: []domain.PackageVersion{}, TopLevel: []domain.InstalledVersion{}},
	}, nil
}

func (p blockingParser) Supports(path string) bool {
	return filepath.Base(path) == p.fileName
}

func (p blockingParser) Parse(context.Context, domain.ManifestSource) (domain.Manifest, error) {
	<-p.release
	return domain.Manifest{}, nil
}

func (r fakeRegistry) FetchMetadata(_ context.Context, pkg domain.Package) (domain.PackageMetadata, error) {
	versions, ok := r.versions[pkg.Name]
	if !ok {
		return domain.PackageMetadata{}, fmt.Errorf("%s: %w", pkg.Name, domain.ErrNotFound)
	}
	return domain.PackageMetadata{Versions: versions}, nil
}

func (r fakeRegistry) FetchDetails(_ context.Context, pkg domain.Package) (domain.PackageDetails, error) {
	details, ok := r.details[pkg.Name]
	if !ok {
		return domain.PackageDetails{}, fmt.Errorf("%s: %w", pkg.Name, domain.ErrNotFound)
	}
	return details, nil
}

func (r slowDetails) FetchDetails(ctx context.Context, _ domain.Package) (domain.PackageDetails, error) {
	<-ctx.Done()
	return domain.PackageDetails{}, ctx.Err()
}

func (fixedClock) Now() time.Time {
	return testNow
}

func (noLookups) Sleep(context.Context, time.Duration) error {
	return errLookupsOff
}

func (noLookups) Now() time.Time {
	return testNow
}

func (immediateLookups) Now() time.Time {
	return testNow
}

// Sleep lets a lookup start at once and never lets the notify interval run out, so a lookup notifies
// once, when all its packages are in.
func (immediateLookups) Sleep(ctx context.Context, d time.Duration) error {
	if d != testNotifyInterval {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (s *session) hover(t *testing.T, uri string, line, character int) (hoverResult, bool) {
	t.Helper()
	resp := s.mustCall(t, "textDocument/hover", map[string]any{
		"textDocument": map[string]any{"uri": uri},
		"position":     map[string]any{"line": line, "character": character},
	})
	if string(resp.Result) == "null" {
		return hoverResult{}, false
	}
	var got hoverResult
	if err := json.Unmarshal(resp.Result, &got); err != nil {
		t.Fatalf("decode hover %s: %v", resp.Result, err)
	}
	return got, true
}

func (v knownVulnerabilities) FetchVulnerabilities(
	_ context.Context, packages []domain.PackageVersion,
) (map[domain.PackageVersion]domain.VulnerabilityReport, error) {
	reports := map[domain.PackageVersion]domain.VulnerabilityReport{}
	for _, pkg := range packages {
		vulns, ok := v[pkg]
		if !ok {
			vulns = []domain.Vulnerability{}
		}
		reports[pkg] = domain.VulnerabilityReport{Vulnerabilities: vulns}
	}
	return reports, nil
}
