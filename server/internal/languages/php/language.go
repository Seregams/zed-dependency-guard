package php

import (
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/languages/php/versioning"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/lockfile"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/vulndb/ghsa"
)

func New(client *httpclient.Client, vulnerabilities domain.VulnerabilitySource) domain.Language {
	versions := versioning.Composer()
	runtimeAdvisories := ghsa.New(ghsa.DefaultConfig(client,
		map[domain.Package]string{Runtime: advisoryRepository},
		map[domain.Ecosystem]domain.VersionScheme{Ecosystem: versions},
	))
	return domain.Language{
		Manifests:       ManifestParser{},
		Registry:        NewRegistry(DefaultRegistryConfig(client)),
		Versions:        versions,
		Lockfiles:       NewLockfileResolver(lockfile.NewReader(ParseComposerLock)),
		Vulnerabilities: NewVulnerabilitySource(vulnerabilities, runtimeAdvisories),
		Runtimes:        NewRuntimeResolver(LocalBinary{Timeout: probeTimeout}),
	}
}
