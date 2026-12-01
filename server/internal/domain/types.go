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

type ManifestSource struct {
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
	// Parse reads the dependencies with byte ranges into source.Text. RequirementRange is empty where the
	// text does not spell the requirement literally (an escape in a JSON string). PlatformVersions are the
	// versions the manifest tells the package manager to assume for platform requirements, such as Composer's
	// config.platform. A malformed manifest is an error wrapping ErrParse.
	Parse(ctx context.Context, source ManifestSource) (Manifest, error)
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

type LockfileSource struct {
	Path string
	Text string
}

type LockfileParser interface {
	// Parse reads what a lock-file installs from a registry. TopLevel lists what the project root gets, by
	// the name the project requires it under; formats that do not record it leave it empty. An unknown format
	// is an error wrapping errors.ErrUnsupported, a malformed file one wrapping ErrParse.
	Parse(ctx context.Context, source LockfileSource) (InstalledPackages, error)
}

type LockfileResolver interface {
	// LockfileNames lists the lock-files Resolve looks for, including ones it cannot read.
	LockfileNames() []string
	// Resolve finds and reads the lock-file of a manifest. No lock-file, or several with no way to choose, is
	// a status of the result, not an error.
	Resolve(ctx context.Context, manifest Manifest) (Resolution, error)
}

type RuntimeVersion struct {
	PackageVersion
	Origin string
	Err    error
}

type RuntimeResolver interface {
	// Runtimes finds the installed version of each runtime the platform requirements name, such as PHP. A
	// version that cannot be found comes as Err, wrapping ErrNotFound when there is nowhere to read it from.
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
	Stable            string
	Compatible        string
	SameMajor         string
	StableIsNewer     bool
	Prerelease        string
	PrereleaseIsNewer bool
}

type VersionScheme interface {
	// Latest picks the newest stable version, the newest one the requirement allows and the newest
	// pre-release above Stable; a missing one is empty. SameMajor keeps the major version, or the minor one
	// below 1.0.0, of the version the requirement is written with. StableIsNewer and PrereleaseIsNewer report
	// a version above everything the requirement allows.
	Latest(requirement string, versions []string) (LatestVersions, error)
	// VersionSpan locates the single version of a simple requirement, 1.2.3 in ^1.2.3, so that replacing it
	// keeps the operator. Ranges, unions, wildcards, < and > report false.
	VersionSpan(requirement string) (ByteRange, bool)
	Compare(a, b string) (int, error)
	// Upgrades lists the versions above installed, oldest first: those the requirement allows, the stable
	// ones, and the stable ones that keep the major version, or the minor one below 1.0.0, of installed.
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
	// FetchVulnerabilities returns a report for every distinct package version, with records of one
	// vulnerability under different IDs merged. A package that could not be checked gets an error in its
	// report; the call fails only when no package was checked.
	FetchVulnerabilities(ctx context.Context, packages []PackageVersion) (map[PackageVersion]VulnerabilityReport, error)
}
