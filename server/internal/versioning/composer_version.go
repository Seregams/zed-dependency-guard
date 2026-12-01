package versioning

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// normalizeComposerVersion reads a release as Composer's VersionParser::normalize does: 1.2-RC1 is
// 1.2.0.0-RC1. Branches such as dev-main are an error: only releases are compared.
func normalizeComposerVersion(text string) (composerVersion, error) {
	version := strings.TrimSpace(text)
	if match := composerAliasPattern.FindStringSubmatch(version); match != nil {
		version = match[1]
	}
	version = composerFlagSuffixPattern.ReplaceAllString(version, "")
	if match := composerBuildPattern.FindStringSubmatch(version); match != nil {
		version = match[1]
	}

	if match := composerClassicalPattern.FindStringSubmatch(version); match != nil {
		numbers := match[1] + orZero(match[2]) + orZero(match[3]) + orZero(match[4])
		return newComposerVersion(numbers + modifierSuffix(match[5], match[6], match[7])), nil
	}
	if match := composerDatePattern.FindStringSubmatch(version); match != nil {
		numbers := composerNonDigitPattern.ReplaceAllString(match[1], ".")
		return newComposerVersion(numbers + modifierSuffix(match[2], match[3], match[4])), nil
	}
	if composerBranchPattern.MatchString(version) {
		return composerVersion{}, fmt.Errorf("parse version %q: %w: a branch, not a release", text, domain.ErrParse)
	}
	return composerVersion{}, fmt.Errorf("parse version %q: %w: not a Composer version", text, domain.ErrParse)
}

func newComposerVersion(normalized string) composerVersion {
	return composerVersion{
		normalized: normalized,
		parts:      phpVersionParts(normalized),
		stability:  composerStabilityOf(normalized),
	}
}

func orZero(part string) string {
	if part == "" {
		return ".0"
	}
	return part
}

func modifierSuffix(name, number, dev string) string {
	if name == string(stabilityStable) {
		return ""
	}
	suffix := ""
	if name != "" {
		suffix = "-" + expandStability(name) + strings.TrimLeft(number, ".-")
	}
	if dev != "" {
		suffix += composerDevSuffix
	}
	return suffix
}

func expandStability(name string) string {
	lower := strings.ToLower(name)
	if expanded, ok := expandedStabilities[lower]; ok {
		return expanded
	}
	return lower
}

// composerStabilityOf follows Composer's VersionParser::parseStability; patch releases are stable.
func composerStabilityOf(version string) stability {
	version = composerRefPattern.ReplaceAllString(version, "")
	if strings.HasPrefix(version, "dev-") || strings.HasSuffix(version, composerDevSuffix) {
		return stabilityDev
	}
	match := composerStabilityPattern.FindStringSubmatch(strings.ToLower(version))
	switch {
	case match[3] != "":
		return stabilityDev
	case match[1] == "beta" || match[1] == "b":
		return stabilityBeta
	case match[1] == "alpha" || match[1] == "a":
		return stabilityAlpha
	case match[1] == "rc":
		return stabilityRC
	}
	return stabilityStable
}

func (v composerVersion) compare(other composerVersion) int {
	return comparePHPVersions(v.parts, other.parts)
}

func (v composerVersion) number(index int) string {
	if index >= len(v.parts) {
		return ""
	}
	return v.parts[index]
}

// phpVersionParts splits a version the way PHP's version_compare reads it.
func phpVersionParts(version string) []string {
	var canonical strings.Builder
	for i := 0; i < len(version); i++ {
		c := version[i]
		switch {
		case i == 0:
			canonical.WriteByte(c)
		case c == '-' || c == '_' || c == '+':
			writeDot(&canonical)
		case isDigit(c) && isNonDigit(version[i-1]) || isDigit(version[i-1]) && isNonDigit(c):
			writeDot(&canonical)
			canonical.WriteByte(c)
		case !isAlphanumeric(c):
			writeDot(&canonical)
		default:
			canonical.WriteByte(c)
		}
	}
	return strings.Split(canonical.String(), ".")
}

func writeDot(b *strings.Builder) {
	if s := b.String(); s != "" && s[len(s)-1] != '.' {
		b.WriteByte('.')
	}
}

// comparePHPVersions orders versions as PHP's version_compare does: numbers by value, words by rank (dev <
// alpha < beta < RC < a number < patch).
func comparePHPVersions(a, b []string) int {
	for i := range min(len(a), len(b)) {
		if order := comparePHPParts(a[i], b[i]); order != 0 {
			return order
		}
	}
	switch {
	case len(a) > len(b):
		return phpExtraPartOrder(a[len(b)])
	case len(a) < len(b):
		return -phpExtraPartOrder(b[len(a)])
	}
	return 0
}

func phpExtraPartOrder(part string) int {
	if isNumber(part) {
		return 1
	}
	return cmp.Compare(phpFormOrder(part), phpFormOrder(composerNumberForm))
}

func comparePHPParts(a, b string) int {
	aNumber, bNumber := isNumber(a), isNumber(b)
	switch {
	case aNumber && bNumber:
		return compareNumbers(a, b)
	case aNumber:
		return cmp.Compare(phpFormOrder(composerNumberForm), phpFormOrder(b))
	case bNumber:
		return cmp.Compare(phpFormOrder(a), phpFormOrder(composerNumberForm))
	}
	return cmp.Compare(phpFormOrder(a), phpFormOrder(b))
}

func phpFormOrder(form string) int {
	for _, special := range phpSpecialForms {
		if strings.HasPrefix(form, special.prefix) {
			return special.order
		}
	}
	return phpUnknownFormOrder
}

func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if order := cmp.Compare(len(a), len(b)); order != 0 {
		return order
	}
	return strings.Compare(a, b)
}

func isNumber(part string) bool {
	return part != "" && isDigit(part[0])
}

func isDigit(c byte) bool {
	return '0' <= c && c <= '9'
}

func isNonDigit(c byte) bool {
	return !isDigit(c) && c != '.'
}

func isAlphanumeric(c byte) bool {
	return isDigit(c) || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}
