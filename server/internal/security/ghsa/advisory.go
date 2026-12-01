package ghsa

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func translate(document advisoryDocument) advisory {
	vuln := domain.Vulnerability{
		ID:               document.GHSAID,
		Aliases:          aliases(document),
		Summary:          document.Summary,
		Severity:         severityOf(document.Severity),
		AffectedRanges:   []domain.AffectedRange{},
		AffectedVersions: []string{},
		References:       []string{},
		Page:             document.HTMLURL,
	}
	if document.HTMLURL != "" {
		vuln.References = append(vuln.References, document.HTMLURL)
	}
	found := advisory{vulnerability: vuln, ranges: [][]comparison{}}
	for _, affected := range document.Vulnerabilities {
		ranges, err := parseRange(affected.VulnerableVersionRange)
		if err != nil {
			found.err = fmt.Errorf("%s: %w", document.GHSAID, err)
			return found
		}
		found.ranges = append(found.ranges, ranges...)
	}
	found.ranges = withBranchStarts(found.ranges)
	for _, r := range found.ranges {
		found.vulnerability = withRange(found.vulnerability, r)
	}
	return found
}

// withBranchStarts opens a range with only an upper bound at the start of its release line when another range
// ends in a lower line: php-src writes "< 8.2.35", "< 8.3.36", and read literally the second would cover
// 8.2.35.
func withBranchStarts(ranges [][]comparison) [][]comparison {
	adjusted := make([][]comparison, 0, len(ranges))
	for _, r := range ranges {
		line, ok := upperLine(r)
		lowerLineEnds := slices.ContainsFunc(ranges, func(other []comparison) bool {
			otherLine, ok := upperLine(other)
			return ok && (otherLine.major < line.major || otherLine.major == line.major && otherLine.minor < line.minor)
		})
		if ok && lowerLineEnds {
			start := comparison{operator: operatorAtLeast, version: fmt.Sprintf(branchStartFormat, line.major, line.minor)}
			r = append([]comparison{start}, r...)
		}
		adjusted = append(adjusted, r)
	}
	return adjusted
}

func upperLine(r []comparison) (branch, bool) {
	if len(r) != 1 || (r[0].operator != operatorBelow && r[0].operator != operatorAtMost) {
		return branch{}, false
	}
	match := branchPattern.FindStringSubmatch(r[0].version)
	if match == nil {
		return branch{}, false
	}
	major, majorErr := strconv.Atoi(match[1])
	minor, minorErr := strconv.Atoi(match[2])
	return branch{major: major, minor: minor}, majorErr == nil && minorErr == nil
}

func aliases(document advisoryDocument) []string {
	found := []string{}
	for _, id := range document.Identifiers {
		if id.Type != ghsaIdentifier && id.Value != "" && !slices.Contains(found, id.Value) {
			found = append(found, id.Value)
		}
	}
	if document.CVEID != "" && !slices.Contains(found, document.CVEID) {
		found = append(found, document.CVEID)
	}
	return found
}

func severityOf(level string) domain.Severity {
	if severity, ok := severityLevels[strings.ToLower(level)]; ok {
		return severity
	}
	return domain.SeverityUnknown
}

// parseRange reads GitHub's vulnerable version range: comparisons joined by commas, all of which must hold,
// or hyphen ranges joined by commas, one of which must hold.
func parseRange(text string) ([][]comparison, error) {
	parts := strings.Split(text, rangeSeparator)
	if slices.ContainsFunc(parts, func(part string) bool { return strings.Contains(part, hyphenSeparator) }) {
		ranges := [][]comparison{}
		for _, part := range parts {
			low, high, ok := strings.Cut(strings.TrimSpace(part), hyphenSeparator)
			if !ok || strings.TrimSpace(low) == "" || strings.TrimSpace(high) == "" {
				return nil, fmt.Errorf("%w: version range %q", domain.ErrParse, text)
			}
			ranges = append(ranges, []comparison{
				{operator: operatorAtLeast, version: strings.TrimSpace(low)},
				{operator: operatorAtMost, version: strings.TrimSpace(high)},
			})
		}
		return ranges, nil
	}

	comparisons := []comparison{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		op, version := operatorExactly, part
		if i := slices.IndexFunc(prefixOperators, func(o operator) bool { return strings.HasPrefix(part, string(o)) }); i >= 0 {
			op, version = prefixOperators[i], strings.TrimSpace(strings.TrimPrefix(part, string(prefixOperators[i])))
		}
		if version == "" || strings.ContainsAny(version, operatorSymbols) {
			return nil, fmt.Errorf("%w: version range %q", domain.ErrParse, text)
		}
		comparisons = append(comparisons, comparison{operator: op, version: version})
	}
	return [][]comparison{comparisons}, nil
}

// withRange adds a range as OSV events, the form the rest of the server reads. A single exact version goes to
// the affected versions.
func withRange(vuln domain.Vulnerability, comparisons []comparison) domain.Vulnerability {
	if len(comparisons) == 1 && comparisons[0].operator == operatorExactly {
		vuln.AffectedVersions = append(slices.Clone(vuln.AffectedVersions), comparisons[0].version)
		return vuln
	}
	events := []domain.RangeEvent{{Kind: domain.RangeEventKindIntroduced}}
	for _, c := range comparisons {
		switch c.operator {
		case operatorAtLeast, operatorAbove:
			events[0].Version = c.version
		case operatorBelow:
			events = append(events, domain.RangeEvent{Kind: domain.RangeEventKindFixed, Version: c.version})
		case operatorAtMost:
			events = append(events, domain.RangeEvent{Kind: domain.RangeEventKindLastAffected, Version: c.version})
		case operatorExactly:
		}
	}
	vuln.AffectedRanges = append(slices.Clone(vuln.AffectedRanges), domain.AffectedRange{Events: events})
	return vuln
}

func affecting(advisories []advisory, scheme domain.VersionScheme, version string) ([]domain.Vulnerability, error) {
	vulns := []domain.Vulnerability{}
	for _, a := range advisories {
		if a.err != nil {
			return nil, a.err
		}
		hit, err := coversAny(a.ranges, scheme, version)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.vulnerability.ID, err)
		}
		if hit {
			vulns = append(vulns, a.vulnerability)
		}
	}
	return vulns, nil
}

func coversAny(ranges [][]comparison, scheme domain.VersionScheme, version string) (bool, error) {
	for _, comparisons := range ranges {
		covered := true
		for _, c := range comparisons {
			order, err := scheme.Compare(version, c.version)
			if err != nil {
				return false, fmt.Errorf("compare %s with %s: %w", version, c.version, err)
			}
			covered = covered && holds(c.operator, order)
		}
		if covered {
			return true, nil
		}
	}
	return false, nil
}

func holds(op operator, order int) bool {
	switch op {
	case operatorAtLeast:
		return order >= 0
	case operatorAbove:
		return order > 0
	case operatorAtMost:
		return order <= 0
	case operatorBelow:
		return order < 0
	case operatorExactly:
	}
	return order == 0
}
