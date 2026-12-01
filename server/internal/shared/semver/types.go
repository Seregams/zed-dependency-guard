package semver

import depsdev "deps.dev/util/semver"

type NPMScheme struct {
	system depsdev.System
}

type candidate struct {
	text    string
	version *depsdev.Version
}
