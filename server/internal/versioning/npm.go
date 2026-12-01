package versioning

import (
	"fmt"
	"slices"
	"strings"

	"deps.dev/util/semver"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func NPM() NPMScheme {
	return NPMScheme{system: semver.NPM}
}

// Latest allows a pre-release, as npm does, only when the requirement names a pre-release of the same
// major.minor.patch.
func (s NPMScheme) Latest(requirement string, versions []string) (domain.LatestVersions, error) {
	constraint, err := s.system.ParseConstraint(requirement)
	if err != nil {
		return domain.LatestVersions{}, fmt.Errorf("parse requirement %q: %w: %w", requirement, domain.ErrParse, err)
	}

	written, hasWritten := s.writtenVersion(requirement)
	var newest, stable, compatible, sameMajor candidate
	for _, c := range s.candidates(versions) {
		if c.newerThan(newest) {
			newest = c
		}
		if !c.version.IsPrerelease() && c.newerThan(stable) {
			stable = c
		}
		if constraint.MatchVersion(c.version) && c.newerThan(compatible) {
			compatible = c
		}
		if hasWritten && !c.version.IsPrerelease() && keepsLine(written, c.version) && c.newerThan(sameMajor) {
			sameMajor = c
		}
	}
	var prerelease candidate
	if newest.version != nil && newest.version.IsPrerelease() {
		prerelease = newest
	}
	return domain.LatestVersions{
		Stable:            stable.text,
		Compatible:        compatible.text,
		SameMajor:         sameMajor.text,
		StableIsNewer:     s.aboveAllowed(constraint, stable, compatible),
		Prerelease:        prerelease.text,
		PrereleaseIsNewer: s.aboveAllowed(constraint, prerelease, compatible),
	}, nil
}

func (s NPMScheme) writtenVersion(requirement string) (*semver.Version, bool) {
	span, ok := s.VersionSpan(requirement)
	if !ok {
		return nil, false
	}
	version, err := s.system.Parse(requirement[span.Start:span.End])
	return version, err == nil
}

// keepsLine tells whether v is newer than written within npm's caret line: the major version, or the minor
// one below 1.0.0.
func keepsLine(written, v *semver.Version) bool {
	order, diff := written.Difference(v)
	major, _ := written.Major()
	return order < 0 && diff != semver.DiffMajor && (major != 0 || diff != semver.DiffMinor)
}

// aboveAllowed tells whether c lies above every version the requirement allows. An unsatisfiable requirement
// has nothing to be above.
func (s NPMScheme) aboveAllowed(constraint *semver.Constraint, c, compatible candidate) bool {
	if c.version == nil || constraint.MatchVersion(c.version) {
		return false
	}
	if compatible.version != nil {
		return c.newerThan(compatible)
	}
	lowest, err := constraint.CalculateMinVersion()
	return err == nil && c.version.Compare(lowest) > 0 && !s.leadsToAllowed(constraint, c)
}

// leadsToAllowed tells whether c is a pre-release of an allowed version, as 2.5.0-beta.1 is for ^2.0.0: npm
// does not install it, yet it lies inside the range.
func (s NPMScheme) leadsToAllowed(constraint *semver.Constraint, c candidate) bool {
	if !c.version.IsPrerelease() {
		return false
	}
	release, _, _ := strings.Cut(c.version.Canon(false), "-")
	version, err := s.system.Parse(release)
	return err == nil && constraint.MatchVersion(version)
}

func (s NPMScheme) VersionSpan(requirement string) (domain.ByteRange, bool) {
	match := npmSimpleRequirementPattern.FindStringSubmatchIndex(requirement)
	if match == nil {
		return domain.ByteRange{}, false
	}
	span := domain.ByteRange{Start: match[2], End: match[3]}
	if _, err := s.system.Parse(requirement[span.Start:span.End]); err != nil {
		return domain.ByteRange{}, false
	}
	return span, true
}

func (s NPMScheme) Compare(a, b string) (int, error) {
	first, err := s.parse(a)
	if err != nil {
		return 0, err
	}
	second, err := s.parse(b)
	if err != nil {
		return 0, err
	}
	return first.Compare(second), nil
}

func (s NPMScheme) Upgrades(installed, requirement string, versions []string) (domain.Upgrades, error) {
	base, err := s.parse(installed)
	if err != nil {
		return domain.Upgrades{}, err
	}
	constraint, err := s.system.ParseConstraint(requirement)
	if err != nil {
		return domain.Upgrades{}, fmt.Errorf("parse requirement %q: %w: %w", requirement, domain.ErrParse, err)
	}

	above := slices.DeleteFunc(s.candidates(versions), func(c candidate) bool { return c.version.Compare(base) <= 0 })
	slices.SortStableFunc(above, func(a, b candidate) int { return a.version.Compare(b.version) })
	upgrades := domain.Upgrades{Allowed: []string{}, SameMajor: []string{}, Stable: []string{}}
	for _, c := range above {
		if constraint.MatchVersion(c.version) {
			upgrades.Allowed = append(upgrades.Allowed, c.text)
		}
		if c.version.IsPrerelease() {
			continue
		}
		upgrades.Stable = append(upgrades.Stable, c.text)
		if keepsLine(base, c.version) {
			upgrades.SameMajor = append(upgrades.SameMajor, c.text)
		}
	}
	return upgrades, nil
}

func (s NPMScheme) parse(text string) (*semver.Version, error) {
	version, err := s.system.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("parse version %q: %w: %w", text, domain.ErrParse, err)
	}
	if version.IsWildcard() {
		return nil, fmt.Errorf("parse version %q: %w: a range, not one version", text, domain.ErrParse)
	}
	return version, nil
}

func (s NPMScheme) candidates(versions []string) []candidate {
	candidates := make([]candidate, 0, len(versions))
	for _, text := range versions {
		version, err := s.system.Parse(text)
		if err != nil || version.IsWildcard() {
			continue
		}
		candidates = append(candidates, candidate{text: text, version: version})
	}
	return candidates
}

func (c candidate) newerThan(other candidate) bool {
	return other.version == nil || c.version.Compare(other.version) > 0
}
