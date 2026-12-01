package config

import "errors"

var (
	ErrUnknownSetting = errors.New("unknown setting")
	ErrInvalidValue   = errors.New("invalid value")
)

const (
	sectionUpdates         = "updates"
	sectionVulnerabilities = "vulnerabilities"
	fieldEnabled           = "enabled"
	fieldPrereleases       = "prereleases"
	fieldDiagnostic        = "diagnostic"
	fieldIgnore            = "ignore"
	fieldPackage           = "package"
	fieldID                = "id"
	fieldReason            = "reason"
	fieldUntil             = "until"
	jsonNull               = "null"
	dateLayout             = "2006-01-02"
)

var levels = []Level{LevelOff, LevelHint, LevelInfo, LevelWarning, LevelError}
