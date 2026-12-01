package versioning

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// parseComposerConstraint reads a requirement as Composer's VersionParser::parseConstraints does. A branch is
// an error: only releases are known.
func parseComposerConstraint(requirement string) (composerConstraint, error) {
	constraint := composerConstraint{alternatives: [][]comparison{}}
	parts := []string{}
	for _, alternative := range composerOrPattern.Split(strings.TrimSpace(requirement), -1) {
		comparisons := []comparison{}
		for _, part := range splitComposerAnd(alternative) {
			parsed, err := parseComposerPart(part)
			if err != nil {
				return composerConstraint{}, fmt.Errorf("parse requirement %q: %w", requirement, err)
			}
			comparisons = append(comparisons, parsed...)
			parts = append(parts, part)
		}
		constraint.alternatives = append(constraint.alternatives, comparisons)
	}
	constraint.stability = admittedStability(parts)
	return constraint, nil
}

// splitComposerAnd splits at the commas and spaces Composer reads as AND, keeping ">= 1.0", "1.0 - 2.0" and
// "1.0.5 as 1.0.0" whole.
func splitComposerAnd(alternative string) []string {
	parts := []string{}
	start := 0
	for i := 0; i < len(alternative); {
		if !isAndSeparator(alternative[i]) {
			i++
			continue
		}
		end := i
		for end < len(alternative) && isAndSeparator(alternative[end]) {
			end++
		}
		if splitsAt(alternative[:i], alternative[i:end], alternative[end:]) {
			parts = append(parts, alternative[start:i])
			start = end
		}
		i = end
	}
	return append(parts, alternative[start:])
}

func isAndSeparator(c byte) bool {
	return c == ' ' || c == ','
}

func splitsAt(before, separator, after string) bool {
	return before != "" && after != "" &&
		strings.Count(separator, ",") <= 1 &&
		!strings.ContainsAny(before[len(before)-1:], "=<>-") &&
		!strings.HasSuffix(before, "as") &&
		!strings.HasPrefix(after, "as") &&
		!strings.HasPrefix(after, "-")
}

// parseComposerPart reads one part as Composer's VersionParser::parseConstraint does.
func parseComposerPart(part string) ([]comparison, error) {
	if match := composerAliasPattern.FindStringSubmatch(part); match != nil {
		part = match[1]
	}
	flag := ""
	if match := composerFlagPattern.FindStringSubmatch(part); match != nil {
		part = cmp.Or(match[1], "*")
		if match[2] != string(stabilityStable) {
			flag = match[2]
		}
	}

	if match := composerAnyPattern.FindStringSubmatch(part); match != nil {
		if match[1] != "" || match[2] != "" {
			return []comparison{{operator: operatorGreaterOrEqual, version: newComposerVersion(composerLowestDev)}}, nil
		}
		return []comparison{}, nil
	}
	if strings.HasPrefix(part, composerTildeArrow) {
		return nil, fmt.Errorf("%q: %w: ~> is not a Composer operator", part, domain.ErrParse)
	}
	if match := composerTildePattern.FindStringSubmatch(part); match != nil {
		position := deepestNumber(match[1:5])
		return lowerAndUpper(part[len(composerTilde):], match, max(1, position-1))
	}
	if match := composerCaretPattern.FindStringSubmatch(part); match != nil {
		return lowerAndUpper(part[1:], match, caretPosition(match[1:5]))
	}
	if match := composerWildcardPattern.FindStringSubmatch(part); match != nil {
		return wildcardRange(match)
	}
	if match := composerHyphenPattern.FindStringSubmatch(part); match != nil {
		return hyphenRange(match)
	}
	return operatorComparison(part, flag)
}

// lowerAndUpper builds a tilde or caret range up to the dev releases of the version raised at position.
func lowerAndUpper(written string, match []string, position int) ([]comparison, error) {
	if match[5] == "" && match[7] == "" {
		written += composerDevSuffix
	}
	lower, err := normalizeComposerVersion(written)
	if err != nil {
		return nil, err
	}
	upper, err := versionAt(match[1:5], position, 1)
	if err != nil {
		return nil, err
	}
	return []comparison{
		{operator: operatorGreaterOrEqual, version: lower},
		{operator: operatorLess, version: newComposerVersion(upper + composerDevSuffix)},
	}, nil
}

func wildcardRange(match []string) ([]comparison, error) {
	numbers := []string{match[1], match[2], match[3], ""}
	position := deepestNumber(numbers)
	lower, err := versionAt(numbers, position, 0)
	if err != nil {
		return nil, err
	}
	upper, err := versionAt(numbers, position, 1)
	if err != nil {
		return nil, err
	}
	upperBound := comparison{operator: operatorLess, version: newComposerVersion(upper + composerDevSuffix)}
	if lower+composerDevSuffix == composerLowestDev {
		return []comparison{upperBound}, nil
	}
	return []comparison{{operator: operatorGreaterOrEqual, version: newComposerVersion(lower + composerDevSuffix)}, upperBound}, nil
}

// hyphenRange admits every version that starts with a partial upper bound; a full one is inclusive.
func hyphenRange(match []string) ([]comparison, error) {
	from, err := normalizeComposerVersion(match[1])
	if err != nil {
		return nil, err
	}
	if match[6] == "" && match[8] == "" {
		from = newComposerVersion(from.normalized + composerDevSuffix)
	}
	to, err := normalizeComposerVersion(match[9])
	if err != nil {
		return nil, err
	}
	lower := comparison{operator: operatorGreaterOrEqual, version: from}
	if match[11] != "" && match[12] != "" || match[14] != "" || match[16] != "" {
		return []comparison{lower, {operator: operatorLessOrEqual, version: to}}, nil
	}
	position := 2
	if match[11] == "" {
		position = 1
	}
	upper, err := versionAt(match[10:14], position, 1)
	if err != nil {
		return nil, err
	}
	return []comparison{lower, {operator: operatorLess, version: newComposerVersion(upper + composerDevSuffix)}}, nil
}

// operatorComparison: as in Composer, < and >= on a version without a stability reach down to its dev
// releases.
func operatorComparison(part, flag string) ([]comparison, error) {
	match := composerComparisonPattern.FindStringSubmatch(part)
	version, err := normalizeComposerVersion(match[2])
	if err != nil {
		return nil, err
	}
	op := composerOperators[match[1]]
	switch {
	case op != operatorEqual && flag != "" && version.stability == stabilityStable:
		version = newComposerVersion(version.normalized + "-" + flag)
	case (op == operatorLess || op == operatorGreaterOrEqual) && !composerModifierEndPattern.MatchString(strings.ToLower(match[2])):
		version = newComposerVersion(version.normalized + composerDevSuffix)
	}
	return []comparison{{operator: op, version: version}}, nil
}

func deepestNumber(numbers []string) int {
	for i := len(numbers) - 1; i > 0; i-- {
		if numbers[i] != "" {
			return i + 1
		}
	}
	return 1
}

func caretPosition(numbers []string) int {
	switch {
	case numbers[0] != composerZero || numbers[1] == "":
		return 1
	case numbers[1] != composerZero || numbers[2] == "":
		return 2
	}
	return 3
}

// versionAt builds a four-number version as Composer's manipulateVersionString does.
func versionAt(numbers []string, position, increment int) (string, error) {
	kept := append([]string{}, numbers[:position]...)
	last, err := strconv.Atoi(kept[position-1])
	if err != nil {
		return "", fmt.Errorf("raise %q: %w: %w", kept[position-1], domain.ErrParse, err)
	}
	kept[position-1] = strconv.Itoa(last + increment)
	return strings.Join(append(kept, zeros(4-position)...), "."), nil
}

func zeros(n int) []string {
	return strings.Split(strings.Repeat(composerZero+".", n), ".")[:n]
}

// admittedStability is the least stable release a requirement admits: an @ flag wins, else a version written
// with a stability, else stable.
func admittedStability(parts []string) stability {
	admitted, flagged := stabilityStable, false
	for _, part := range parts {
		if match := composerExplicitFlagPattern.FindStringSubmatch(part); match != nil {
			admitted, flagged = lessStable(admitted, normalizeStability(match[1])), true
		}
	}
	if flagged {
		return admitted
	}
	for _, part := range parts {
		written := composerInferredAliasPattern.ReplaceAllString(part, "$1")
		if composerSingleTokenPattern.MatchString(written) {
			admitted = lessStable(admitted, composerStabilityOf(written))
		}
	}
	return admitted
}

func normalizeStability(name string) stability {
	if lower := strings.ToLower(name); lower != composerRC {
		return stability(lower)
	}
	return stabilityRC
}

func lessStable(a, b stability) stability {
	if stabilityRank[b] > stabilityRank[a] {
		return b
	}
	return a
}

func (c composerConstraint) matches(v composerVersion) bool {
	for _, alternative := range c.alternatives {
		if passesAll(alternative, v) {
			return true
		}
	}
	return false
}

// admits reports whether Composer would install v: it matches and is stable enough.
func (c composerConstraint) admits(v composerVersion) bool {
	return stabilityRank[v.stability] <= stabilityRank[c.stability] && c.matches(v)
}

func passesAll(comparisons []comparison, v composerVersion) bool {
	for _, c := range comparisons {
		if !c.passes(v) {
			return false
		}
	}
	return true
}

func (c comparison) passes(v composerVersion) bool {
	order := v.compare(c.version)
	switch c.operator {
	case operatorEqual:
		return order == 0
	case operatorNotEqual:
		return order != 0
	case operatorLess:
		return order < 0
	case operatorLessOrEqual:
		return order <= 0
	case operatorGreater:
		return order > 0
	case operatorGreaterOrEqual:
		return order >= 0
	}
	return false
}

func (c composerConstraint) lowestAdmitted() (composerVersion, bool) {
	var lowest composerVersion
	for i, alternative := range c.alternatives {
		bound, ok := lowerBound(alternative)
		if !ok {
			return composerVersion{}, false
		}
		if i == 0 || bound.compare(lowest) < 0 {
			lowest = bound
		}
	}
	return lowest, len(c.alternatives) > 0
}

func lowerBound(comparisons []comparison) (composerVersion, bool) {
	var bound composerVersion
	found := false
	for _, c := range comparisons {
		switch c.operator {
		case operatorEqual, operatorGreater, operatorGreaterOrEqual:
			if !found || c.version.compare(bound) > 0 {
				bound, found = c.version, true
			}
		case operatorNotEqual, operatorLess, operatorLessOrEqual:
		}
	}
	return bound, found
}
