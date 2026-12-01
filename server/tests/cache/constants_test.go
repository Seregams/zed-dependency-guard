package cache_test

import "time"

const (
	testTTL         = 10 * time.Minute
	testNegativeTTL = 2 * time.Minute
	testMaxEntries  = 2
	callers         = 10
)

var testNow = time.Date(2026, time.October, 26, 12, 0, 0, 0, time.UTC)
