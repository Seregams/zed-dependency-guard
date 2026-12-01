package versioning

import "deps.dev/util/semver"

type NPMScheme struct {
	system semver.System
}

type candidate struct {
	text    string
	version *semver.Version
}

type ComposerScheme struct{}

type composerVersion struct {
	normalized string
	parts      []string
	stability  stability
}

type composerCandidate struct {
	text    string
	version composerVersion
	ok      bool
}

type composerConstraint struct {
	alternatives [][]comparison
	stability    stability
}

type comparison struct {
	operator operator
	version  composerVersion
}

type phpSpecialForm struct {
	prefix string
	order  int
}
