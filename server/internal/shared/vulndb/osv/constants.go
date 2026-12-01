package osv

import (
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

const (
	DefaultBaseURL     = "https://api.osv.dev"
	EcosystemNPM       = "npm"
	EcosystemPackagist = "Packagist"
)

const vulnerabilityPage = "https://osv.dev/vulnerability/"

const (
	queryBatchPath = "/v1/querybatch"
	recordPath     = "/v1/vulns/"
)

const (
	contentTypeHeader = "Content-Type"
	jsonContentType   = "application/json"
)

const (
	maxQueriesPerBatch      = 1000
	maxBatchPages           = 10
	maxConcurrentRecordGets = 8
)

const (
	queryTTL         = 1 * time.Hour
	maxCachedQueries = 2000
	recordTTL        = 24 * time.Hour
	maxCachedRecords = 1000
	keySeparator     = "\x00"
)

const (
	introducedSinceFirst = "0"
	limitInfinity        = "*"
)

var rangeTypes = map[string]bool{"SEMVER": true, "ECOSYSTEM": true}

var severityLevels = map[string]domain.Severity{
	"LOW":      domain.SeverityLow,
	"MODERATE": domain.SeverityMedium,
	"MEDIUM":   domain.SeverityMedium,
	"HIGH":     domain.SeverityHigh,
	"CRITICAL": domain.SeverityCritical,
}
