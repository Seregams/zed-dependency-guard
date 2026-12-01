package ghsa_test

import "github.com/Seregams/zed-dependency-guard/server/internal/core/domain"

const (
	fixtures         = "../../../testdata/vulndb/ghsa/"
	advisoriesFile   = fixtures + "advisories.json"
	secondPageFile   = fixtures + "second-page.json"
	malformedFile    = fixtures + "malformed-range.json"
	advisoriesPath   = "/repos/php/php-src/security-advisories"
	advisoriesQuery  = "state=published&per_page=100"
	phpRepository    = "php/php-src"
	testUserAgent    = "dependency-guard-test/1.0"
	acceptValue      = "application/vnd.github+json"
	apiVersionValue  = "2022-11-28"
	secondPageCursor = "after=Y3Vyc29y"
)

const packagist domain.Ecosystem = "Packagist"

var (
	php     = domain.Package{Ecosystem: packagist, Name: "php"}
	unknown = domain.Package{Ecosystem: packagist, Name: "acme/unknown"}
)
