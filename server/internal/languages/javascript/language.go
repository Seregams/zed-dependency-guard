package javascript

import (
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/lockfile"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/semver"
)

func New(client *httpclient.Client, vulnerabilities domain.VulnerabilitySource) domain.Language {
	return domain.Language{
		Manifests:       ManifestParser{},
		Registry:        NewRegistry(DefaultRegistryConfig(client)),
		Versions:        semver.NPM(),
		Lockfiles:       NewLockfileResolver(lockfile.NewReader(ParseLockfile)),
		Vulnerabilities: vulnerabilities,
	}
}
