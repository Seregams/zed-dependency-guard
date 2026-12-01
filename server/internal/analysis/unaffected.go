package analysis

import (
	"fmt"
	"slices"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// NearestUnaffected finds the lowest version above installed that none of vulns affects: first among the
// versions requirement allows, then the stable ones of the same major, then all stable ones. Within a group a
// version that is not deprecated wins. It is empty when none qualifies.
func NearestUnaffected(
	versions domain.VersionScheme, installed, requirement string, metadata domain.PackageMetadata, vulns []domain.Vulnerability,
) (string, error) {
	upgrades, err := versions.Upgrades(installed, requirement, metadata.Versions)
	if err != nil {
		return "", fmt.Errorf("upgrades of %s within %s: %w", installed, requirement, err)
	}
	ordered, err := withOrderedEvents(versions, vulns)
	if err != nil {
		return "", err
	}

	for _, group := range [][]string{upgrades.Allowed, upgrades.SameMajor, upgrades.Stable} {
		found, err := firstUnaffected(versions, group, metadata.Deprecated, ordered)
		if err != nil || found != "" {
			return found, err
		}
	}
	return "", nil
}

func firstUnaffected(versions domain.VersionScheme, group, deprecated []string, vulns []domain.Vulnerability) (string, error) {
	fallback := ""
	for _, version := range group {
		hit, err := affectsAny(versions, vulns, version)
		switch {
		case err != nil:
			return "", err
		case hit:
			continue
		case !slices.Contains(deprecated, version):
			return version, nil
		case fallback == "":
			fallback = version
		}
	}
	return fallback, nil
}

func affectsAny(versions domain.VersionScheme, vulns []domain.Vulnerability, version string) (bool, error) {
	for _, vuln := range vulns {
		if slices.Contains(vuln.AffectedVersions, version) {
			return true, nil
		}
		for _, r := range vuln.AffectedRanges {
			hit, err := inRange(versions, r.Events, version)
			if err != nil {
				return false, fmt.Errorf("evaluate %s against %s: %w", version, vuln.ID, err)
			}
			if hit {
				return true, nil
			}
		}
	}
	return false, nil
}

// inRange evaluates range events, ordered by version, as OSV's IsVulnerable does.
func inRange(versions domain.VersionScheme, events []domain.RangeEvent, version string) (bool, error) {
	vulnerable, limited, belowLimit := false, false, false
	for _, e := range events {
		order, err := compareToEvent(versions, version, e.Version)
		if err != nil {
			return false, err
		}
		switch e.Kind {
		case domain.RangeEventKindIntroduced:
			vulnerable = vulnerable || order >= 0
		case domain.RangeEventKindFixed:
			vulnerable = vulnerable && order < 0
		case domain.RangeEventKindLastAffected:
			vulnerable = vulnerable && order <= 0
		case domain.RangeEventKindLimit:
			limited, belowLimit = true, belowLimit || order < 0
		}
	}
	return vulnerable && (!limited || belowLimit), nil
}

func withOrderedEvents(versions domain.VersionScheme, vulns []domain.Vulnerability) ([]domain.Vulnerability, error) {
	ordered := make([]domain.Vulnerability, 0, len(vulns))
	for _, vuln := range vulns {
		ranges := make([]domain.AffectedRange, 0, len(vuln.AffectedRanges))
		for _, r := range vuln.AffectedRanges {
			events := slices.Clone(r.Events)
			var sortErr error
			slices.SortStableFunc(events, func(a, b domain.RangeEvent) int {
				order, err := compareToEvent(versions, a.Version, b.Version)
				if err != nil && sortErr == nil {
					sortErr = err
				}
				return order
			})
			if sortErr != nil {
				return nil, fmt.Errorf("order ranges of %s: %w", vuln.ID, sortErr)
			}
			ranges = append(ranges, domain.AffectedRange{Events: events})
		}
		vuln.AffectedRanges = ranges
		ordered = append(ordered, vuln)
	}
	return ordered, nil
}

func compareToEvent(versions domain.VersionScheme, version, event string) (int, error) {
	switch {
	case event == "" && version == "":
		return 0, nil
	case event == "":
		return 1, nil
	case version == "":
		return -1, nil
	}
	order, err := versions.Compare(version, event)
	if err != nil {
		return 0, fmt.Errorf("compare %s with %s: %w", version, event, err)
	}
	return order, nil
}
