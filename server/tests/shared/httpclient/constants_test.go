package httpclient_test

import "time"

const (
	testUserAgent   = "dependency-guard-test/1.0"
	testBaseDelay   = time.Second
	testMaxDelay    = 10 * time.Second
	testMaxAttempts = 3
	testMaxBody     = 1024
	testTimeout     = 50 * time.Millisecond
	secret          = "s3cret-t0ken"
)

var testNow = time.Date(2026, time.October, 26, 12, 0, 0, 0, time.UTC)
