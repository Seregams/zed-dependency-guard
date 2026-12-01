package composer

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/internal/lockfile"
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
	Client         *httpclient.Client
	BaseURL        string
	PageURL        string
	PHPReleasesURL string
	Packages       cache.Config
}

type Registry struct {
	baseURL        string
	pageURL        string
	phpReleasesURL string
	client         *httpclient.Client
	packages       *cache.Cache[releases]
}

type phpRelease struct {
	Date string `json:"date"`
}

type PHPProbe interface {
	Version(ctx context.Context) (string, error)
}

type LocalPHP struct {
	Timeout time.Duration
}

type RuntimeResolver struct {
	php      PHPProbe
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
