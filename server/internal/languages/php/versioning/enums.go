package versioning

type stability string

const (
	stabilityStable stability = "stable"
	stabilityRC     stability = "RC"
	stabilityBeta   stability = "beta"
	stabilityAlpha  stability = "alpha"
	stabilityDev    stability = "dev"
)

type operator string

const (
	operatorEqual          operator = "=="
	operatorNotEqual       operator = "!="
	operatorLess           operator = "<"
	operatorLessOrEqual    operator = "<="
	operatorGreater        operator = ">"
	operatorGreaterOrEqual operator = ">="
)
