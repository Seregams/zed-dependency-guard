package versioning

import (
	"slices"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func Composer() ComposerScheme {
	return ComposerScheme{}
}

// Latest picks versions as Composer installs them: matching the requirement and at least as stable as it asks
// for, which is stable unless it has an @ flag or names a pre-release.
func (ComposerScheme) Latest(requirement string, versions []string) (domain.LatestVersions, error) {
	constraint, err := parseComposerConstraint(requirement)
	if err != nil {
		return domain.LatestVersions{}, err
	}

	written, hasWritten := writtenComposerVersion(requirement)
	var newest, stable, compatible, sameMajor composerCandidate
	for _, c := range composerCandidates(versions) {
		if c.newerThan(newest) {
			newest = c
		}
		isStable := c.version.stability == stabilityStable
		if isStable && c.newerThan(stable) {
			stable = c
		}
		if constraint.admits(c.version) && c.newerThan(compatible) {
			compatible = c
		}
		if hasWritten && isStable && keepsComposerLine(written, c.version) && c.newerThan(sameMajor) {
			sameMajor = c
		}
	}
	var prerelease composerCandidate
	if newest.ok && newest.version.stability != stabilityStable {
		prerelease = newest
	}
	return domain.LatestVersions{
		Stable:            stable.text,
		Compatible:        compatible.text,
		SameMajor:         sameMajor.text,
		StableIsNewer:     aboveConstraint(constraint, stable, compatible),
		Prerelease:        prerelease.text,
		PrereleaseIsNewer: aboveConstraint(constraint, prerelease, compatible),
	}, nil
}

func writtenComposerVersion(requirement string) (composerVersion, bool) {
	span, ok := Composer().VersionSpan(requirement)
	if !ok {
		return composerVersion{}, false
	}
	version, err := normalizeComposerVersion(requirement[span.Start:span.End])
	return version, err == nil
}

// keepsComposerLine tells whether v is newer than written within Composer's caret line: the major version, or
// the minor one below 1.0.0.
func keepsComposerLine(written, v composerVersion) bool {
	sameMajor := compareNumbers(written.number(0), v.number(0)) == 0
	sameMinor := compareNumbers(written.number(1), v.number(1)) == 0
	return v.compare(written) > 0 && sameMajor && (compareNumbers(written.number(0), composerZero) != 0 || sameMinor)
}

// aboveConstraint tells whether c lies above every version the constraint admits. A pre-release inside the
// range is not admitted, yet not above it.
func aboveConstraint(constraint composerConstraint, c, compatible composerCandidate) bool {
	if !c.ok || constraint.admits(c.version) {
		return false
	}
	if compatible.ok {
		return c.newerThan(compatible)
	}
	if constraint.matches(c.version) {
		return false
	}
	lowest, bounded := constraint.lowestAdmitted()
	return !bounded || c.version.compare(lowest) > 0
}

// VersionSpan needs three numbers after a tilde: ~1.2 admits 1.x while ~1.2.3 admits only 1.2.x, so writing a
// full version would narrow the range.
func (ComposerScheme) VersionSpan(requirement string) (domain.ByteRange, bool) {
	match := composerSimplePattern.FindStringSubmatchIndex(requirement)
	if match == nil {
		return domain.ByteRange{}, false
	}
	isTilde := match[2] >= 0 && requirement[match[2]:match[3]] == composerTilde
	if isTilde && strings.Count(requirement[match[4]:match[5]], ".") < 2 {
		return domain.ByteRange{}, false
	}
	span := domain.ByteRange{Start: match[4], End: match[5]}
	if match[6] >= 0 {
		span.End = match[7]
	}
	if _, err := normalizeComposerVersion(requirement[span.Start:span.End]); err != nil {
		return domain.ByteRange{}, false
	}
	return span, true
}

// Compare orders versions as Composer does: 1.2 equals 1.2.0, dev comes before alpha, and 1.0.0-p1 after
// 1.0.0.
func (ComposerScheme) Compare(a, b string) (int, error) {
	first, err := normalizeComposerVersion(a)
	if err != nil {
		return 0, err
	}
	second, err := normalizeComposerVersion(b)
	if err != nil {
		return 0, err
	}
	return first.compare(second), nil
}

func (ComposerScheme) Upgrades(installed, requirement string, versions []string) (domain.Upgrades, error) {
	base, err := normalizeComposerVersion(installed)
	if err != nil {
		return domain.Upgrades{}, err
	}
	constraint, err := parseComposerConstraint(requirement)
	if err != nil {
		return domain.Upgrades{}, err
	}

	above := slices.DeleteFunc(composerCandidates(versions), func(c composerCandidate) bool { return c.version.compare(base) <= 0 })
	slices.SortStableFunc(above, func(a, b composerCandidate) int { return a.version.compare(b.version) })
	upgrades := domain.Upgrades{Allowed: []string{}, SameMajor: []string{}, Stable: []string{}}
	for _, c := range above {
		if constraint.admits(c.version) {
			upgrades.Allowed = append(upgrades.Allowed, c.text)
		}
		if c.version.stability != stabilityStable {
			continue
		}
		upgrades.Stable = append(upgrades.Stable, c.text)
		if keepsComposerLine(base, c.version) {
			upgrades.SameMajor = append(upgrades.SameMajor, c.text)
		}
	}
	return upgrades, nil
}

func composerCandidates(versions []string) []composerCandidate {
	candidates := make([]composerCandidate, 0, len(versions))
	for _, text := range versions {
		version, err := normalizeComposerVersion(text)
		if err != nil {
			continue
		}
		candidates = append(candidates, composerCandidate{text: text, version: version, ok: true})
	}
	return candidates
}

func (c composerCandidate) newerThan(other composerCandidate) bool {
	return !other.ok || c.version.compare(other.version) > 0
}
