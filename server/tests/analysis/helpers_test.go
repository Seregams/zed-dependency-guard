package analysis_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/versioning"
)

func testConfig(clock *fakeClock, registry *fakeRegistry) analysis.Config {
	return analysis.Config{
		Ecosystems: []analysis.Ecosystem{{
			Parser: npmParser, Registry: registry, Versions: versioning.NPM(), Lockfiles: newResolver(), Vulnerabilities: newVulnerabilities(),
		}},
		Logger:         slog.New(slog.DiscardHandler),
		Clock:          clock,
		Debounce:       testDebounce,
		NotifyInterval: testNotifyInterval,
		MaxFetches:     testMaxFetches,
	}
}

func newAnalyzer(cfg analysis.Config) (*analysis.Analyzer, *recorder) {
	rec := &recorder{}
	return analysis.New(cfg, rec.record), rec
}

func settledAnalyzer() *analysis.Analyzer {
	analyzer, _ := newAnalyzer(testConfig(settledClock(), newRegistry()))
	return analyzer
}

func mustAnalyze(t *testing.T, analyzer *analysis.Analyzer, path string, version int32, text string) {
	t.Helper()
	if err := analyzer.Analyze(t.Context(), document(path, version, text)); err != nil {
		t.Fatalf("Analyze %s version %d: %v", path, version, err)
	}
}

func document(path string, version int32, text string) analysis.Document {
	return analysis.Document{Key: "file://" + path, Version: version, Source: domain.ManifestSource{Path: path, Text: text}}
}

func constraint(name, section, pkg, requirement string) domain.Dependency {
	return domain.Dependency{
		Name:    name,
		Section: section,
		Spec: domain.Spec{
			Kind:        domain.SpecKindConstraint,
			Package:     domain.Package{Ecosystem: "npm", Name: pkg},
			Requirement: requirement,
		},
	}
}

func withRanges(dep domain.Dependency, nameStart, specStart int) domain.Dependency {
	dep.NameRange = domain.ByteRange{Start: nameStart, End: nameStart + len(dep.Name) + 2}
	dep.SpecRange = domain.ByteRange{Start: specStart, End: specStart + len(dep.Spec.Requirement) + 2}
	return dep
}

func written(dep domain.Dependency, start int) domain.Dependency {
	dep.RequirementRange = domain.ByteRange{Start: start, End: start + len(dep.Spec.Requirement)}
	return dep
}

func declaredAt(name, requirement string, nameStart int) domain.Dependency {
	dep := constraint(name, "dependencies", name, requirement)
	specStart := nameStart + len(name) + len(`"":`)
	dep.NameRange = domain.ByteRange{Start: nameStart, End: nameStart + len(name) + 2}
	dep.SpecRange = domain.ByteRange{Start: specStart, End: specStart + len(requirement) + 2}
	dep.RequirementRange = domain.ByteRange{Start: specStart + 1, End: specStart + 1 + len(requirement)}
	return dep
}

func otherSpec(name string, kind domain.SpecKind) domain.Dependency {
	return domain.Dependency{Name: name, Section: "dependencies", Spec: domain.Spec{Kind: kind}}
}

func platform(name, requirement string) domain.Dependency {
	return domain.Dependency{Name: name, Section: "require", Spec: domain.Spec{Kind: domain.SpecKindPlatform, Requirement: requirement}}
}

func (p stubParser) Supports(path string) bool {
	return filepath.Base(path) == p.fileName
}

func (p stubParser) Parse(_ context.Context, source domain.ManifestSource) (domain.Manifest, error) {
	manifest, ok := p.manifests[source.Text]
	if !ok {
		return domain.Manifest{}, fmt.Errorf("parse %s: %w", source.Path, domain.ErrParse)
	}
	return manifest, nil
}

func newRegistry() *fakeRegistry {
	return &fakeRegistry{
		versions: map[string][]string{
			"react": {"17.0.2", "18.2.0", "18.3.1", "19.0.0"},
			"vue":   {"3.4.0", "3.4.21", "3.5.13"},
			"a":     {"1.0.0", "1.1.0"},
			"b":     {"1.0.0", "1.1.0"},
			"c":     {"1.0.0", "1.1.0"},
			"d":     {"1.0.0", "1.1.0"},
			"e":     {"1.0.0", "1.1.0"},
			"old":   {"1.0.0", "1.1.0"},
			"lint":  {"9.39.1", "9.39.4", "10.13.0"},
			"chain": {"1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5"},
			"next":  {"1.0.0", "1.1.0", "2.0.0-rc.1", "2.0.0-rc.2"},
		},
		deprecated: map[string][]string{
			"old": {"1.0.0", "1.1.0"},
		},
		details: map[string]domain.PackageDetails{
			"react": {Description: "React is a JavaScript library for building user interfaces.", Homepage: "https://react.dev/"},
		},
		failures: map[string]error{
			"left-pad": fmt.Errorf("left-pad: %w", domain.ErrNotFound),
			"private":  fmt.Errorf("private: %w", domain.ErrUnauthorized),
		},
	}
}

// FetchMetadata answers from the fake's tables. With holdFirst set, the first call waits for it and
// ignores ctx, as a registry that answers late would; a package in slow waits for its channel or ctx;
// with hold set, every call waits for it or ctx.
func (r *fakeRegistry) FetchMetadata(ctx context.Context, pkg domain.Package) (domain.PackageMetadata, error) {
	first := r.begin(pkg.Name)
	defer r.end()

	if first && r.holdFirst != nil {
		<-r.holdFirst
	}
	if slow, ok := r.slow[pkg.Name]; ok {
		select {
		case <-slow:
		case <-ctx.Done():
			return domain.PackageMetadata{}, ctx.Err()
		}
	}
	if r.hold != nil {
		select {
		case <-r.hold:
		case <-ctx.Done():
			return domain.PackageMetadata{}, ctx.Err()
		}
	}
	if err, ok := r.failures[pkg.Name]; ok {
		return domain.PackageMetadata{}, err
	}
	return domain.PackageMetadata{Versions: r.versions[pkg.Name], Deprecated: r.deprecated[pkg.Name]}, nil
}

func (r *fakeRegistry) FetchDetails(_ context.Context, pkg domain.Package) (domain.PackageDetails, error) {
	if err, ok := r.failures[pkg.Name]; ok {
		return domain.PackageDetails{}, err
	}
	return r.details[pkg.Name], nil
}

func (r *fakeRegistry) begin(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, name)
	r.inFlight++
	r.maxInFlight = max(r.maxInFlight, r.inFlight)
	return len(r.calls) == 1
}

func (r *fakeRegistry) end() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.inFlight--
}

func (r *fakeRegistry) assertCalls(t *testing.T, want ...string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	got := slices.Sorted(slices.Values(r.calls))
	if !slices.Equal(got, want) {
		t.Errorf("registry calls = %v, want %v", got, want)
	}
}

func (r *fakeRegistry) assertInFlight(t *testing.T, want int) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inFlight != want {
		t.Errorf("fetches in flight = %d, want %d", r.inFlight, want)
	}
}

func settledClock() *fakeClock {
	clock := pendingClock()
	clock.settle()
	return clock
}

func pendingClock() *fakeClock {
	return &fakeClock{settled: make(chan struct{})}
}

// Sleep waits for the document to settle when asked for the debounce, and for tick when asked for the
// notify interval; with no tick the interval never runs out, so a lookup notifies only when it ends.
func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	release := c.tick
	if d == testDebounce {
		c.mu.Lock()
		c.durations = append(c.durations, d)
		c.mu.Unlock()
		release = c.settled
	}

	select {
	case <-release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) setNow(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

func (c *fakeClock) settle() {
	close(c.settled)
}

func (c *fakeClock) assertWaitedDebounce(t *testing.T, times int) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if want := slices.Repeat([]time.Duration{testDebounce}, times); !slices.Equal(c.durations, want) {
		t.Errorf("waited %v, want %v", c.durations, want)
	}
}

func (r *recorder) record(_ context.Context, _ string, version int32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.versions = append(r.versions, version)
}

func (r *recorder) assertVersions(t *testing.T, want ...int32) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Equal(r.versions, want) {
		t.Errorf("looked-up versions = %v, want %v", r.versions, want)
	}
}

func assertLookups(t *testing.T, analyzer *analysis.Analyzer, key string, version int32, want []wantLookup) {
	t.Helper()
	got, ok := analyzer.Lookups(key, version)
	if !ok {
		t.Fatalf("Lookups(%s, %d) not ready", key, version)
	}
	if len(got) != len(want) {
		t.Fatalf("Lookups = %+v, want %d entries", got, len(want))
	}
	for i, lookup := range got {
		w := want[i]
		if lookup.Dependency.Name != w.name || lookup.Latest != w.latest || !errors.Is(lookup.Err, w.err) {
			t.Errorf("lookup %d = {%s %+v %v}, want {%s %+v %v}", i, lookup.Dependency.Name, lookup.Latest, lookup.Err, w.name, w.latest, w.err)
		}
	}
}

func declaredStart(name string) int {
	return map[string]int{"react": 1, "vue": 19}[name]
}

func declaredVersionStart(name string) int {
	return map[string]int{"react": 11, "vue": 27}[name]
}

func newResolver() *fakeResolver {
	return &fakeResolver{names: []string{"package-lock.json", "bun.lock"}, resolution: resolution(domain.LockfileStatusMissing)}
}

func resolution(status domain.LockfileStatus, lockfiles ...string) domain.Resolution {
	return domain.Resolution{
		Status:    status,
		Lockfiles: append([]string{}, lockfiles...),
		Installed: domain.InstalledPackages{All: []domain.PackageVersion{}, TopLevel: []domain.InstalledVersion{}},
	}
}

func (r *fakeResolver) LockfileNames() []string {
	return r.names
}

// Resolve answers with what set gave last. With hold set, it waits for hold or ctx first.
func (r *fakeResolver) Resolve(ctx context.Context, manifest domain.Manifest) (domain.Resolution, error) {
	r.mu.Lock()
	r.manifests = append(r.manifests, manifest)
	hold := r.hold
	r.mu.Unlock()

	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return domain.Resolution{}, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.resolution, r.err
}

func (r *fakeResolver) set(resolution domain.Resolution, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resolution, r.err = resolution, err
}

func (r *fakeResolver) holdNext() chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hold = make(chan struct{})
	return r.hold
}

func (r *fakeResolver) resolved() []domain.Manifest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]domain.Manifest{}, r.manifests...)
}

func newVulnerabilities() *fakeVulnerabilities {
	return &fakeVulnerabilities{
		known:    map[domain.PackageVersion][]domain.Vulnerability{},
		failures: map[domain.PackageVersion]error{},
	}
}

// FetchVulnerabilities answers from the fake's tables; with hold set, it first waits for it or ctx.
func (v *fakeVulnerabilities) FetchVulnerabilities(
	ctx context.Context, packages []domain.PackageVersion,
) (map[domain.PackageVersion]domain.VulnerabilityReport, error) {
	v.mu.Lock()
	v.calls = append(v.calls, slices.SortedFunc(slices.Values(packages), func(a, b domain.PackageVersion) int {
		return strings.Compare(a.Package.Name+"@"+a.Version, b.Package.Name+"@"+b.Version)
	}))
	hold, err := v.hold, cmp.Or(v.callErrs[len(v.calls)-1], v.err)
	v.mu.Unlock()

	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	reports := map[domain.PackageVersion]domain.VulnerabilityReport{}
	for _, pkg := range packages {
		vulns := v.known[pkg]
		if vulns == nil {
			vulns = []domain.Vulnerability{}
		}
		reports[pkg] = domain.VulnerabilityReport{Vulnerabilities: vulns, Err: v.failures[pkg]}
	}
	return reports, nil
}

func (v *fakeVulnerabilities) set(err error, hold chan struct{}) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.err, v.hold = err, hold
}

func (v *fakeVulnerabilities) asked() [][]domain.PackageVersion {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(v.calls)
}
