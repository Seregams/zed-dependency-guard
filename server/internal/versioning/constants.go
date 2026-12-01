package versioning

import "regexp"

var npmSimpleRequirementPattern = regexp.MustCompile(`^\s*(?:\^|~>|~|>=|=)?\s*v?(\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\s*$`)

const composerModifier = `[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\d+)*)?)?([.-]?dev)?`

const composerVersionInConstraint = `v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?` + composerModifier + `(?:\+[^\s]+)?`

var (
	composerAliasPattern         = regexp.MustCompile(`^([^,\s]+) +as +([^,\s]+)$`)
	composerFlagSuffixPattern    = regexp.MustCompile(`(?i)@(?:stable|RC|beta|alpha|dev)$`)
	composerBuildPattern         = regexp.MustCompile(`^([^,\s+]+)\+[^\s]+$`)
	composerClassicalPattern     = regexp.MustCompile(`(?i)^v?(\d{1,5})(\.\d+)?(\.\d+)?(\.\d+)?` + composerModifier + `$`)
	composerDatePattern          = regexp.MustCompile(`(?i)^v?(\d{4}(?:[.:-]?\d{2}){1,6}(?:[.:-]?\d{1,3}){0,2})` + composerModifier + `$`)
	composerNonDigitPattern      = regexp.MustCompile(`\D`)
	composerBranchPattern        = regexp.MustCompile(`(?i)^(?:dev-.+|master|trunk|default|v?\d+(?:\.(?:\d+|[x*])){0,3}[.-]?dev)$`)
	composerStabilityPattern     = regexp.MustCompile(`(?i)` + composerModifier + `(?:\+.*)?$`)
	composerRefPattern           = regexp.MustCompile(`#.+$`)
	composerOrPattern            = regexp.MustCompile(`\s*\|\|?\s*`)
	composerFlagPattern          = regexp.MustCompile(`(?i)^([^,\s]*?)@(stable|RC|beta|alpha|dev)$`)
	composerExplicitFlagPattern  = regexp.MustCompile(`(?i)^[^@]*?@(stable|RC|beta|alpha|dev)$`)
	composerInferredAliasPattern = regexp.MustCompile(`^([^,\s@]+) as .+$`)
	composerSingleTokenPattern   = regexp.MustCompile(`^[^,\s@]+$`)
	composerAnyPattern           = regexp.MustCompile(`(?i)^(v)?[xX*](\.[xX*])*$`)
	composerTildePattern         = regexp.MustCompile(`(?i)^~` + composerVersionInConstraint + `$`)
	composerCaretPattern         = regexp.MustCompile(`(?i)^\^` + composerVersionInConstraint + `$`)
	composerWildcardPattern      = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.[xX*])+$`)
	composerHyphenPattern        = regexp.MustCompile(`(?i)^(` + composerVersionInConstraint + `) +- +(` + composerVersionInConstraint + `)$`)
	composerComparisonPattern    = regexp.MustCompile(`^(<>|!=|>=?|<=?|==?)?\s*(.*)$`)
	composerModifierEndPattern   = regexp.MustCompile(`-` + composerModifier + `$`)
	composerSimplePattern        = regexp.MustCompile(`(?i)^\s*(\^|~|>=|==?)?\s*v?(\d+(?:\.\d+){0,3})([._-]?(?:beta|b|rc|alpha|a|patch|pl|p)(?:[.-]?\d+)*)?(?:@(?:stable|rc|beta|alpha|dev))?\s*$`)
)

const (
	composerTilde      = "~"
	composerTildeArrow = "~>"
	composerDevSuffix  = "-dev"
	composerLowestDev  = "0.0.0.0-dev"
	composerZero       = "0"
	composerRC         = "rc"
	composerNumberForm = "#"
)

var composerOperators = map[string]operator{
	"":   operatorEqual,
	"=":  operatorEqual,
	"==": operatorEqual,
	"!=": operatorNotEqual,
	"<>": operatorNotEqual,
	"<":  operatorLess,
	"<=": operatorLessOrEqual,
	">":  operatorGreater,
	">=": operatorGreaterOrEqual,
}

var stabilityRank = map[stability]int{
	stabilityStable: 0,
	stabilityRC:     5,
	stabilityBeta:   10,
	stabilityAlpha:  15,
	stabilityDev:    20,
}

var expandedStabilities = map[string]string{
	"a":  "alpha",
	"b":  "beta",
	"p":  "patch",
	"pl": "patch",
	"rc": "RC",
}

var phpSpecialForms = []phpSpecialForm{
	{prefix: "dev", order: 0},
	{prefix: "alpha", order: 1},
	{prefix: "a", order: 1},
	{prefix: "beta", order: 2},
	{prefix: "b", order: 2},
	{prefix: "RC", order: 3},
	{prefix: "rc", order: 3},
	{prefix: "#", order: 4},
	{prefix: "pl", order: 5},
	{prefix: "p", order: 5},
}

const phpUnknownFormOrder = -1
