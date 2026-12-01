package lockfile

import (
	"context"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

type Parser struct {
	ecosystem domain.Ecosystem
}

type Reader struct {
	parser    domain.LockfileParser
	installed *cache.Cache[domain.InstalledPackages]
}

type formatReader func(ctx context.Context, source domain.LockfileSource) ([]install, error)

type install struct {
	folder   string
	name     string
	version  string
	topLevel bool
}

type packageLock struct {
	Packages     map[string]packageLockEntry      `json:"packages"`
	Dependencies map[string]packageLockDependency `json:"dependencies"`
}

type packageLockEntry struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Resolved string `json:"resolved"`
	Link     bool   `json:"link"`
}

type packageLockDependency struct {
	Version      string                           `json:"version"`
	Resolved     string                           `json:"resolved"`
	Dependencies map[string]packageLockDependency `json:"dependencies"`
}

type composerLock struct {
	Packages    []composerLockPackage `json:"packages"`
	PackagesDev []composerLockPackage `json:"packages-dev"`
}

type composerLockPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Dist    struct {
		Type string `json:"type"`
	} `json:"dist"`
}
