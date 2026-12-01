package npm

import (
	"encoding/json"
	"io/fs"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/internal/lockfile"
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
	Metadata *cache.Cache[domain.PackageMetadata]
	Details  *cache.Cache[domain.PackageDetails]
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
