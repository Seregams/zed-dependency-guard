package php

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/lockfile"
)

type ManifestParser struct{}

type LockfileResolver struct {
	reader *lockfile.Reader
}

type section struct {
	key   string
	scope domain.Scope
}

type RegistryConfig struct {
	Client      *httpclient.Client
	BaseURL     string
	PageURL     string
	ReleasesURL string
	Packages    cache.Config
}

type Registry struct {
	baseURL     string
	pageURL     string
	releasesURL string
	client      *httpclient.Client
	packages    *cache.Cache[releases]
}

type phpRelease struct {
	Date string `json:"date"`
}

type Probe interface {
	Version(ctx context.Context) (string, error)
}

type LocalBinary struct {
	Timeout time.Duration
}

type RuntimeResolver struct {
	php      Probe
	versions *cache.Cache[string]
}

type VulnerabilitySource struct {
	packages domain.VulnerabilitySource
	php      domain.VulnerabilitySource
}

type releases struct {
	metadata domain.PackageMetadata
	details  domain.PackageDetails
}

type releasesDocument struct {
	Packages map[string][]releaseEntry `json:"packages"`
	Minified string                    `json:"minified"`
}

type releaseEntry struct {
	Version     json.RawMessage `json:"version"`
	Time        json.RawMessage `json:"time"`
	Description json.RawMessage `json:"description"`
	Homepage    json.RawMessage `json:"homepage"`
	Abandoned   json.RawMessage `json:"abandoned"`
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
