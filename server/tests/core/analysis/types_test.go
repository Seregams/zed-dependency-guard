package analysis_test

import (
	"sync"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

type stubParser struct {
	fileName  string
	manifests map[string]domain.Manifest
}

type fakeRegistry struct {
	versions    map[string][]string
	deprecated  map[string][]string
	details     map[string]domain.PackageDetails
	failures    map[string]error
	slow        map[string]chan struct{}
	hold        chan struct{}
	holdFirst   chan struct{}
	mu          sync.Mutex
	calls       []string
	inFlight    int
	maxInFlight int
}

type fakeVulnerabilities struct {
	known    map[domain.PackageVersion][]domain.Vulnerability
	failures map[domain.PackageVersion]error
	mu       sync.Mutex
	err      error
	callErrs map[int]error
	hold     chan struct{}
	calls    [][]domain.PackageVersion
}

type fakeRuntimes struct {
	versions []domain.RuntimeVersion
	mu       sync.Mutex
	calls    int
}

type fakeResolver struct {
	names      []string
	mu         sync.Mutex
	resolution domain.Resolution
	err        error
	hold       chan struct{}
	manifests  []domain.Manifest
}

type fakeClock struct {
	settled   chan struct{}
	tick      chan struct{}
	mu        sync.Mutex
	durations []time.Duration
	now       time.Time
}

type recorder struct {
	mu       sync.Mutex
	versions []int32
}

type wantLookup struct {
	name   string
	latest domain.LatestVersions
	err    error
}
