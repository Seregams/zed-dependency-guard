package domain

import (
	"context"
	"time"
)

type Ecosystem string

type Package struct {
	Ecosystem Ecosystem
	Name      string
}

type PackageVersion struct {
	Package Package
	Version string
}

type ByteRange struct {
	Start int
	End   int
}

type Source struct {
	Path string
	Text string
}

type Manifest struct {
	Path             string
	PackageManager   string
	Dependencies     []Dependency
	PlatformVersions map[string]string
}

type Dependency struct {
	Name             string
	Section          string
	Scope            Scope
	Spec             Spec
	NameRange        ByteRange
	SpecRange        ByteRange
	RequirementRange ByteRange
}

type Spec struct {
	Kind        SpecKind
	Package     Package
	Requirement string
}

type ManifestParser interface {
	Supports(path string) bool
	Parse(ctx context.Context, source Source) (Manifest, error)
}

type Resolution struct {
	Status    LockfileStatus
	Lockfiles []string
	Installed InstalledPackages
}

type InstalledPackages struct {
	All      []PackageVersion
	TopLevel []InstalledVersion
}

type InstalledVersion struct {
	DependencyName string
	PackageVersion
}

type LockfileResolver interface {
	LockfileNames() []string
	Resolve(ctx context.Context, manifest Manifest) (Resolution, error)
}

type RuntimeVersion struct {
	PackageVersion
	Origin string
	Err    error
}

type RuntimeResolver interface {
	Runtimes(ctx context.Context, manifest Manifest) []RuntimeVersion
}

type PackageMetadata struct {
	Versions   []string
	Deprecated []string
	Tags       map[string]string
}

type PackageDetails struct {
	Description string
	Homepage    string
	Page        string
	Published   map[string]time.Time
	Abandoned   bool
	Replacement string
}

type Registry interface {
	FetchMetadata(ctx context.Context, pkg Package) (PackageMetadata, error)
	FetchDetails(ctx context.Context, pkg Package) (PackageDetails, error)
}

type LatestVersions struct {
	Stable                       string
	Compatible                   string
	SameMajor                    string
	StableOutsideRequirement     bool
	Prerelease                   string
	PrereleaseOutsideRequirement bool
}

type VersionScheme interface {
	Latest(requirement string, versions []string) (LatestVersions, error)
	VersionSpan(requirement string) (ByteRange, bool)
	Compare(a, b string) (int, error)
	Upgrades(installed, requirement string, versions []string) (Upgrades, error)
}

type Upgrades struct {
	Allowed   []string
	SameMajor []string
	Stable    []string
}

type Vulnerability struct {
	ID               string
	Aliases          []string
	Summary          string
	Severity         Severity
	AffectedRanges   []AffectedRange
	AffectedVersions []string
	References       []string
	Page             string
}

type AffectedRange struct {
	Events []RangeEvent
}

type RangeEvent struct {
	Kind    RangeEventKind
	Version string
}

type VulnerabilityReport struct {
	Vulnerabilities []Vulnerability
	Err             error
}

type VulnerabilitySource interface {
	FetchVulnerabilities(ctx context.Context, packages []PackageVersion) (map[PackageVersion]VulnerabilityReport, error)
}

type Language struct {
	Manifests       ManifestParser
	Registry        Registry
	Versions        VersionScheme
	Lockfiles       LockfileResolver
	Vulnerabilities VulnerabilitySource
	Runtimes        RuntimeResolver
}
