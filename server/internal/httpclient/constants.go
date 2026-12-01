package httpclient

import "time"

const (
	defaultAttemptTimeout = 15 * time.Second
	defaultMaxAttempts    = 3
	defaultBaseDelay      = 500 * time.Millisecond
	defaultMaxDelay       = 10 * time.Second
	defaultMaxBodyBytes   = 32 * 1024 * 1024
	drainLimitBytes       = 64 * 1024
)

const (
	userAgentHeader          = "User-Agent"
	retryAfterHeader         = "Retry-After"
	linkHeader               = "Link"
	rateLimitRemainingHeader = "X-RateLimit-Remaining"
	rateLimitExhausted       = "0"
	relationParam            = "rel"
	nextRelation             = "next"
)
