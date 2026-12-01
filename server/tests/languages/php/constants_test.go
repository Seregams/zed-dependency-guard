package php_test

const (
	manifestFixtures = "../../testdata/languages/php/manifest"
	manifestSuffix   = ".composer.json"
	goldenSuffix     = ".golden.json"
	manifestPath     = "/project/composer.json"
)

const (
	registryFixtures = "../../testdata/languages/php/registry"
	testUserAgent    = "dependency-guard-test/1.0"
	testPageURL      = "https://packages.example/composer/"
)

const (
	phpReleasesFixture = "php-releases.json"
	phpReleasesPath    = "/releases/index.php?json&max=-1&version=8"
)

const (
	composerLockFixture = "../../testdata/lockfile/composer.composer.lock"
	composerLockGolden  = "../../testdata/lockfile/composer.golden.json"
)
