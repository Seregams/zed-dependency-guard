package config

type Level string

const (
	LevelOff     Level = "off"
	LevelHint    Level = "hint"
	LevelInfo    Level = "info"
	LevelWarning Level = "warning"
	LevelError   Level = "error"
)
