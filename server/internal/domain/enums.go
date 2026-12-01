package domain

type Scope string

const (
	ScopeProd     Scope = "prod"
	ScopeDev      Scope = "dev"
	ScopePeer     Scope = "peer"
	ScopeOptional Scope = "optional"
)

type SpecKind string

const (
	SpecKindConstraint  SpecKind = "constraint"
	SpecKindTag         SpecKind = "tag"
	SpecKindWorkspace   SpecKind = "workspace"
	SpecKindPath        SpecKind = "path"
	SpecKindGit         SpecKind = "git"
	SpecKindURL         SpecKind = "url"
	SpecKindPlatform    SpecKind = "platform"
	SpecKindUnsupported SpecKind = "unsupported"
)

type LockfileStatus string

const (
	LockfileStatusMissing   LockfileStatus = "missing"
	LockfileStatusFound     LockfileStatus = "found"
	LockfileStatusAmbiguous LockfileStatus = "ambiguous"
)

type Severity string

const (
	SeverityUnknown  Severity = "unknown"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

type RangeEventKind string

const (
	RangeEventKindIntroduced   RangeEventKind = "introduced"
	RangeEventKindFixed        RangeEventKind = "fixed"
	RangeEventKindLastAffected RangeEventKind = "last_affected"
	RangeEventKindLimit        RangeEventKind = "limit"
)
