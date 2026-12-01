package osv

import (
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// mergeAliases joins vulnerabilities that share an ID or an alias, directly or through another one.
func mergeAliases(vulns []domain.Vulnerability) []domain.Vulnerability {
	groups := []aliasGroup{}
	for _, vuln := range vulns {
		joined := newAliasGroup(vuln)
		apart := []aliasGroup{}
		for _, group := range groups {
			if joined.overlaps(group) {
				joined.absorb(group)
			} else {
				apart = append(apart, group)
			}
		}
		apart = append(apart, joined)
		groups = apart
	}

	merged := make([]domain.Vulnerability, 0, len(groups))
	for _, group := range groups {
		merged = append(merged, group.merge())
	}
	slices.SortFunc(merged, compareIDs)
	return merged
}

func newAliasGroup(vuln domain.Vulnerability) aliasGroup {
	ids := map[string]bool{vuln.ID: true}
	for _, alias := range vuln.Aliases {
		if alias != "" {
			ids[alias] = true
		}
	}
	return aliasGroup{ids: ids, members: []domain.Vulnerability{vuln}}
}

func (g aliasGroup) overlaps(other aliasGroup) bool {
	for id := range other.ids {
		if g.ids[id] {
			return true
		}
	}
	return false
}

func (g *aliasGroup) absorb(other aliasGroup) {
	maps.Copy(g.ids, other.ids)
	g.members = append(g.members, other.members...)
}

// merge takes the smallest ID of the group, the first summary in ID order and the highest severity; the other
// IDs become aliases.
func (g aliasGroup) merge() domain.Vulnerability {
	members := slices.SortedFunc(slices.Values(g.members), compareIDs)
	merged := domain.Vulnerability{
		ID:               members[0].ID,
		Aliases:          []string{},
		Severity:         domain.SeverityUnknown,
		AffectedRanges:   []domain.AffectedRange{},
		AffectedVersions: []string{},
		References:       []string{},
		Page:             vulnerabilityPage + url.PathEscape(members[0].ID),
	}
	for _, id := range slices.Sorted(maps.Keys(g.ids)) {
		if id != merged.ID {
			merged.Aliases = append(merged.Aliases, id)
		}
	}
	for _, member := range members {
		if merged.Summary == "" {
			merged.Summary = member.Summary
		}
		if slices.Index(domain.SeverityOrder, member.Severity) > slices.Index(domain.SeverityOrder, merged.Severity) {
			merged.Severity = member.Severity
		}
		for _, r := range member.AffectedRanges {
			if !containsRange(merged.AffectedRanges, r) {
				merged.AffectedRanges = append(merged.AffectedRanges, r)
			}
		}
		merged.AffectedVersions = append(merged.AffectedVersions, member.AffectedVersions...)
		for _, ref := range member.References {
			if !slices.Contains(merged.References, ref) {
				merged.References = append(merged.References, ref)
			}
		}
	}
	slices.Sort(merged.AffectedVersions)
	merged.AffectedVersions = slices.Compact(merged.AffectedVersions)
	return merged
}

func containsRange(ranges []domain.AffectedRange, r domain.AffectedRange) bool {
	return slices.ContainsFunc(ranges, func(known domain.AffectedRange) bool {
		return slices.Equal(known.Events, r.Events)
	})
}

func compareIDs(a, b domain.Vulnerability) int {
	return strings.Compare(a.ID, b.ID)
}
