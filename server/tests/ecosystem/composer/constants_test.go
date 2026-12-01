package composer_test

const (
	manifestFixtures = "../../testdata/ecosystem/composer/manifest"
	manifestSuffix   = ".composer.json"
	goldenSuffix     = ".golden.json"
	manifestPath     = "/project/composer.json"
)

const (
	registryFixtures = "../../testdata/ecosystem/composer/registry"
	testUserAgent    = "dependency-guard-test/1.0"
	testPageURL      = "https://packages.example/composer/"
)

const (
	phpReleasesFixture = "php-releases.json"
	phpReleasesPath    = "/releases/index.php?json&max=-1&version=8"
)

const composerLockFixture = "../../testdata/lockfile/composer.composer.lock"
