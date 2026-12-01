package php

import (
	"errors"
	"regexp"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

const Ecosystem domain.Ecosystem = "Packagist"

var Runtime = domain.Package{Ecosystem: Ecosystem, Name: "php"}

const advisoryRepository = "php/php-src"

const (
	manifestFileName = "composer.json"
	lockfileName     = "composer.lock"
	installDirName   = "vendor"
	selfVersion      = "self.version"
	quote            = `"`
	configKey        = "config"
	platformKey      = "platform"
)

var sections = []section{
	{key: "require", scope: domain.ScopeProd},
	{key: "require-dev", scope: domain.ScopeDev},
}

var (
	platformPackagePattern = regexp.MustCompile(`(?i)^(?:php(?:-64bit|-ipv6|-zts|-debug)?|hhvm|(?:ext|lib)-[a-z0-9](?:[_.-]?[a-z0-9]+)*|composer(?:-(?:plugin|runtime)-api)?)$`)
	packageNamePattern     = regexp.MustCompile(`^[^/\s]+/[^/\s]+$`)
)

const (
	DefaultRegistryURL = "https://repo.packagist.org"
	DefaultPageURL     = "https://packagist.org/packages/"
	DefaultReleasesURL = "https://www.php.net/releases/index.php?json&max=-1&version=8"
	Homepage           = "https://www.php.net"
)

const phpReleaseDateLayout = "2 Jan 2006"

const (
	platformOrigin       = "config.platform.php"
	localPHPOrigin       = "php on PATH"
	phpCommand           = "php"
	phpVersionSeparators = "~+-"
	probeTimeout         = 5 * time.Second
	phpWaitDelay         = 1 * time.Second
	phpVersionTTL        = 10 * time.Minute
)

var phpArgs = []string{"-n", "-r", "echo PHP_VERSION;"}

var phpVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+\S*$`)

const (
	releasesPathFormat = "%s/p2/%s.json"
	minifiedFormat     = "composer/2.0"
	unsetMarker        = `"__unset"`
	versionPrefixes    = "vV"
)

const (
	pathDistType = "path"
	devSuffix    = "dev"
)

var releaseStartPattern = regexp.MustCompile(`^[vV]?[0-9]`)

var (
	errNullLockfile   = errors.New("lock-file is null")
	errUnnamedPackage = errors.New("a package without a name")
)
