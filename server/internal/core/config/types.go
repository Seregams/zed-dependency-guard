package config

import "time"

type Settings struct {
	Updates         Updates
	Vulnerabilities Vulnerabilities
}

type Updates struct {
	Enabled     bool
	Prereleases bool
	Diagnostic  Level
	Ignore      []PackageIgnore
}

type Vulnerabilities struct {
	Enabled    bool
	Diagnostic Level
	Ignore     []VulnerabilityIgnore
}

type PackageIgnore struct {
	Package string
	Ignore
}

type VulnerabilityIgnore struct {
	ID string
	Ignore
}

type Ignore struct {
	Reason string
	Until  Date
}

type Date struct {
	Year  int
	Month time.Month
	Day   int
}
