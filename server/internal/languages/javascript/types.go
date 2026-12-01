package javascript

import (
	"context"
	"encoding/json"
	"io/fs"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/lockfile"
)

type ManifestParser struct{}

type LockfileResolver struct {
	reader *lockfile.Reader
}

type packageManager struct {
	name      string
	lockfiles []string
}

type lockfileFile struct {
	manager string
	path    string
	info    fs.FileInfo
}

type section struct {
	key   string
	scope domain.Scope
}

type RegistryConfig struct {
	Client   *httpclient.Client
	BaseURL  string
	PageURL  string
	Metadata cache.Config
	Details  cache.Config
}

type Registry struct {
	baseURL  string
	pageURL  string
	client   *httpclient.Client
	metadata *cache.Cache[domain.PackageMetadata]
	details  *cache.Cache[domain.PackageDetails]
}

type packageDocument struct {
	Description string                     `json:"description"`
	Homepage    string                     `json:"homepage"`
	Time        map[string]json.RawMessage `json:"time"`
}

type registryDocument struct {
	DistTags map[string]string          `json:"dist-tags"`
	Versions map[string]registryVersion `json:"versions"`
}

type registryVersion struct {
	Deprecated string `json:"deprecated"`
}

type lockfileFormat func(ctx context.Context, source domain.Source) ([]lockfile.Install, error)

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
