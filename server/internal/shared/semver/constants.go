package semver

import "regexp"

var npmSimpleRequirementPattern = regexp.MustCompile(`^\s*(?:\^|~>|~|>=|=)?\s*v?(\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\s*$`)
