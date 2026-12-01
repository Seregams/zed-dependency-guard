package analysis_test

import (
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

const (
	packageKey         = "file:///project/package.json"
	packagePath        = "/project/package.json"
	otherKey           = "file:///project/packages/app/package.json"
	otherPath          = "/project/packages/app/package.json"
	composerKey        = "file:///project/composer.json"
	composerPath       = "/project/composer.json"
	testDebounce       = 300 * time.Millisecond
	testNotifyInterval = 250 * time.Millisecond
	compactText        = `{"react":"^18.0.0","vue":"~3.4.0"}`
	testMaxFetches     = 4
)

var (
	phpPackage     = domain.Package{Ecosystem: "Packagist", Name: "php"}
	phpRequirement = written(domain.Dependency{
		Name: "php", Section: "require", Spec: domain.Spec{Kind: domain.SpecKindPlatform, Package: phpPackage, Requirement: "^8.2"},
	}, 20)
	extensionRequirement = platform("ext-json", "^8.2")
	phpManifest          = domain.Manifest{
		Path:             composerPath,
		Dependencies:     []domain.Dependency{phpRequirement, extensionRequirement},
		PlatformVersions: map[string]string{},
	}
)
