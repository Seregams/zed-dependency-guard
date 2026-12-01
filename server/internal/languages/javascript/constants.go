package javascript

import (
	"errors"
	"regexp"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

const Ecosystem domain.Ecosystem = "npm"

const (
	manifestFileName  = "package.json"
	installDirName    = "node_modules"
	packageManagerKey = "packageManager"
)

var packageManagers = []packageManager{
	{name: "npm", lockfiles: []string{"npm-shrinkwrap.json", "package-lock.json"}},
	{name: "bun", lockfiles: []string{"bun.lock", "bun.lockb"}},
	{name: "pnpm", lockfiles: []string{"pnpm-lock.yaml"}},
	{name: "yarn", lockfiles: []string{"yarn.lock"}},
}

const packageManagerVersionMarker = "@"

const (
	aliasPrefix     = "npm:"
	workspacePrefix = "workspace:"
	quote           = `"`
)

const (
	DefaultRegistryURL = "https://registry.npmjs.org"
	DefaultPageURL     = "https://www.npmjs.com/package/"
)

const fullDocumentAccept = "application/json"

var registryTimeKeys = map[string]bool{"created": true, "modified": true, "unpublished": true}

const (
	acceptHeader              = "Accept"
	abbreviatedMetadataAccept = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"
	escapedSlash              = "%2F"
	npmEscapedSlash           = "%2f"
)

var sections = []section{
	{key: "dependencies", scope: domain.ScopeProd},
	{key: "devDependencies", scope: domain.ScopeDev},
	{key: "peerDependencies", scope: domain.ScopePeer},
	{key: "optionalDependencies", scope: domain.ScopeOptional},
}

var (
	pathPrefixes = []string{"file:", "link:", "portal:", ".", "/", "~/"}
	gitPrefixes  = []string{"git+", "git://", "github:", "gitlab:", "bitbucket:", "gist:"}
	httpPrefixes = []string{"http://", "https://"}
)

var gitHosts = map[string]bool{
	"github.com":      true,
	"gist.github.com": true,
	"gitlab.com":      true,
	"bitbucket.org":   true,
}

var (
	schemePattern          = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	githubShorthandPattern = regexp.MustCompile(`^[^@%/\s.-][^:@%/\s]*/[^:@%/\s]+(#.*)?$`)
	tagPattern             = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)
	versionStartPattern    = regexp.MustCompile(`^[vV]?[0-9xX*]([.+ -]|$)`)
)

var lockfileFormats = map[string]lockfileFormat{
	"package-lock.json":   readPackageLock,
	"npm-shrinkwrap.json": readPackageLock,
	"bun.lock":            readBunLock,
	"pnpm-lock.yaml":      readPnpmLock,
	"yarn.lock":           readYarnLock,
}

const (
	installDirPrefix      = "node_modules/"
	versionMarker         = "@"
	httpPrefix            = "http://"
	httpsPrefix           = "https://"
	yamlDocumentSeparator = "---"
	yarnLocalVersion      = "0.0.0-use.local"
)

var lockedVersionPattern = regexp.MustCompile(`^[0-9]`)

var errNullLockfile = errors.New("lock-file is null")
