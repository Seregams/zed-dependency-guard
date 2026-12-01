package cache

import "time"

const (
	defaultTTL         = 10 * time.Minute
	defaultNegativeTTL = 2 * time.Minute
	defaultMaxEntries  = 1000
)
