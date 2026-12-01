package osv_test

import (
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

const (
	recordFixtures = "../../../testdata/vulndb/osv/records"
	goldenFixtures = "../../../testdata/vulndb/osv/golden"
	goldenSuffix   = ".golden.json"
	testUserAgent  = "dependency-guard-test/1.0"
)

const (
	batchPath               = "/v1/querybatch"
	recordPathPrefix        = "/v1/vulns/"
	maxQueriesPerBatch      = 1000
	maxBatchPages           = 10
	maxConcurrentRecordGets = 8
	slowRecordDelay         = 20 * time.Millisecond
)

const (
	npmEcosystem     domain.Ecosystem = "npm"
	pypiEcosystem    domain.Ecosystem = "pypi"
	unknownEcosystem domain.Ecosystem = "cargo"
)

const (
	queryTTL    = time.Hour
	recordTTL   = 24 * time.Hour
	negativeTTL = 2 * time.Minute
)

var testNow = time.Date(2026, time.October, 30, 12, 0, 0, 0, time.UTC)

const (
	modifiedAt            = "2026-10-01T00:00:00Z"
	changedAt             = "2026-10-29T00:00:00Z"
	withdrawnAt           = "2024-05-01T00:00:00Z"
	syntheticFixedVersion = "2.0.0"
)

var testEcosystems = map[domain.Ecosystem]string{npmEcosystem: "npm", pypiEcosystem: "PyPI"}
