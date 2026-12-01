package analysis

import (
	"errors"
	"time"
)

var (
	ErrUnsupportedDocument = errors.New("no manifest parser supports the document")
	ErrNotAnalyzed         = errors.New("document is not analyzed")
	ErrRuntimeVersion      = errors.New("installed runtime version unknown")
)

const (
	defaultDebounce       = 300 * time.Millisecond
	defaultNotifyInterval = 1500 * time.Millisecond
	defaultMaxFetches     = 8
)

const maxNearestChecks = 3

var defaultSettings = Settings{CheckVulnerabilities: true}
