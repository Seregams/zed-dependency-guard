package analysis

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

type Config struct {
	Ecosystems     []Ecosystem
	Logger         *slog.Logger
	Clock          Clock
	Debounce       time.Duration
	NotifyInterval time.Duration
	MaxFetches     int
}

type Ecosystem struct {
	Parser          domain.ManifestParser
	Registry        domain.Registry
	Versions        domain.VersionScheme
	Lockfiles       domain.LockfileResolver
	Vulnerabilities domain.VulnerabilitySource
	Runtimes        domain.RuntimeResolver
}

type Clock interface {
	Sleep(ctx context.Context, d time.Duration) error
	Now() time.Time
}

type Settings struct {
	CheckVulnerabilities   bool
	IgnoredVulnerabilities []VulnerabilityIgnore
}

type VulnerabilityIgnore struct {
	ID      string
	Expires time.Time
}

type Analyzer struct {
	cfg        Config
	onLookedUp func(ctx context.Context, key string, version int32)
	slots      chan struct{}
	mu         sync.RWMutex
	settings   Settings
	generation uint64
	documents  map[string]*documentState
}

type documentState struct {
	snapshot  snapshot
	known     map[requirement]outcome
	install   installation
	resolved  bool
	exposures map[requirement]exposure
	unchecked map[requirement]uncheckedVersion
}

type Installation struct {
	Status    domain.LockfileStatus
	Lockfiles []string
	Version   string
}

type installation struct {
	resolution domain.Resolution
	err        error
}

type Document struct {
	Key     string
	Version int32
	Source  domain.ManifestSource
}

type Lookup struct {
	Dependency      domain.Dependency
	Latest          domain.LatestVersions
	Err             error
	VersionRange    domain.ByteRange
	VersionEditable bool
}

type Exposure struct {
	Dependency        domain.Dependency
	Installed         string
	Origin            string
	Vulnerabilities   []domain.Vulnerability
	Ignored           []IgnoredVulnerability
	NearestUnaffected string
	VersionRange      domain.ByteRange
	VersionEditable   bool
}

type IgnoredVulnerability struct {
	Vulnerability domain.Vulnerability
	IgnoredAs     string
}

type exposure struct {
	installed       string
	origin          string
	vulnerabilities []domain.Vulnerability
	ignored         []IgnoredVulnerability
	nearest         string
}

type uncheckedVersion struct {
	installed string
	err       error
}

type snapshot struct {
	version    int32
	text       string
	manifest   domain.Manifest
	ecosystem  Ecosystem
	generation uint64
	cancel     context.CancelFunc
}

type textEdit struct {
	start  int
	oldEnd int
	newEnd int
}

type requirement struct {
	pkg  domain.Package
	text string
}

type outcome struct {
	latest domain.LatestVersions
	err    error
}

type lookupRun struct {
	key        string
	version    int32
	generation uint64
	ecosystem  Ecosystem
	manifest   domain.Manifest
	settings   Settings
}

type systemClock struct{}
