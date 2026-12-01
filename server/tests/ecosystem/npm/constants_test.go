package npm_test

const (
	manifestFixtures = "../../testdata/ecosystem/npm/manifest"
	manifestSuffix   = ".package.json"
	goldenSuffix     = ".golden.json"
	manifestPath     = "/project/package.json"
)

const (
	registryFixtures = "../../testdata/ecosystem/npm/registry"
	testUserAgent    = "dependency-guard-test/1.0"
	testPageURL      = "https://packages.example/npm/"
	npmAccept        = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"
)

const lockfileFixtures = "../../testdata/lockfile"
