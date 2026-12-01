package ghsa

import (
	"regexp"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

const DefaultBaseURL = "https://api.github.com"

const (
	advisoriesPathFormat = "%s/repos/%s/%s/security-advisories?state=published&per_page=100"
	maxPages             = 10
	repositorySeparator  = "/"
)

const (
	acceptHeader      = "Accept"
	acceptValue       = "application/vnd.github+json"
	apiVersionHeader  = "X-GitHub-Api-Version"
	apiVersionValue   = "2022-11-28"
	ghsaIdentifier    = "GHSA"
	advisoriesTTL     = 1 * time.Hour
	maxCachedAdvisory = 100
)

const (
	rangeSeparator  = ","
	hyphenSeparator = " - "
	operatorSymbols = " <>="
)

const branchStartFormat = "%d.%d.0"

var branchPattern = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.`)

var prefixOperators = []operator{operatorAtLeast, operatorAtMost, operatorAbove, operatorBelow, operatorExactly}

var severityLevels = map[string]domain.Severity{
	"low":      domain.SeverityLow,
	"medium":   domain.SeverityMedium,
	"moderate": domain.SeverityMedium,
	"high":     domain.SeverityHigh,
	"critical": domain.SeverityCritical,
}
