package analysis

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

type Config struct {
	Languages      []domain.Language
	Logger         *slog.Logger
	Clock          Clock
	Debounce       time.Duration
	NotifyInterval time.Duration
	MaxFetches     int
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
	cfg             Config
	onResultsStored func(ctx context.Context, key string, version int32)
	slots           chan struct{}
	mu              sync.RWMutex
	settings        Settings
	generation      uint64
	documents       map[string]*documentState
}

type documentState struct {
	snapshot       snapshot
	versionResults map[requirement]versionResult
	install        installation
	resolved       bool
	vulnerable     map[requirement]vulnerableVersion
	unchecked      map[requirement]uncheckedVersion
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
	Source  domain.Source
}

type VersionCheck struct {
	Dependency      domain.Dependency
	Latest          domain.LatestVersions
	Err             error
	VersionRange    domain.ByteRange
	VersionEditable bool
}

type VulnerableDependency struct {
	Dependency         domain.Dependency
	Installed          string
	Origin             string
	Vulnerabilities    []domain.Vulnerability
	Ignored            []IgnoredVulnerability
	NearestSafeVersion string
	VersionRange       domain.ByteRange
	VersionEditable    bool
}

type IgnoredVulnerability struct {
	Vulnerability domain.Vulnerability
	IgnoredAs     string
}

type vulnerableVersion struct {
	installed       string
	origin          string
	vulnerabilities []domain.Vulnerability
	ignored         []IgnoredVulnerability
	nearestSafe     string
}

type uncheckedVersion struct {
	installed string
	err       error
}

type snapshot struct {
	version    int32
	text       string
	manifest   domain.Manifest
	language   domain.Language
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

type versionResult struct {
	latest domain.LatestVersions
	err    error
}

type checkRun struct {
	key        string
	version    int32
	generation uint64
	language   domain.Language
	manifest   domain.Manifest
	settings   Settings
}
