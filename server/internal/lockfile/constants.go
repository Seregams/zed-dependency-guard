package lockfile

import (
	"errors"
	"regexp"
)

var formats = map[string]formatReader{
	"package-lock.json":   readPackageLock,
	"npm-shrinkwrap.json": readPackageLock,
	"bun.lock":            readBunLock,
	"pnpm-lock.yaml":      readPnpmLock,
	"yarn.lock":           readYarnLock,
	"composer.lock":       readComposerLock,
}

const cacheKeyFormat = "%s\x00%d\x00%d"

const (
	installDir    = "node_modules/"
	aliasPrefix   = "npm:"
	versionMarker = "@"
	httpPrefix    = "http://"
	httpsPrefix   = "https://"

	yamlDocumentSeparator = "---"
	yarnLocalVersion      = "0.0.0-use.local"
)

var versionStartPattern = regexp.MustCompile(`^[0-9]`)

const (
	composerPathDist  = "path"
	composerDevSuffix = "dev"
)

var composerReleaseStartPattern = regexp.MustCompile(`^[vV]?[0-9]`)

var (
	errNullLockfile           = errors.New("lock-file is null")
	errUnnamedComposerPackage = errors.New("a package without a name")
)
