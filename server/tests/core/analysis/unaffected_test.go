package analysis_test

import (
	"errors"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/semver"
)

func TestNearestSafeVersion(t *testing.T) {
	tests := []struct {
		name        string
		installed   string
		requirement string
		versions    []string
		deprecated  []string
		vulns       []domain.Vulnerability
		want        string
	}{
		{
			name:      "fix the requirement allows",
			installed: "4.17.15", requirement: "^4.17.15",
			versions: []string{"4.17.15", "4.17.19", "4.17.20", "4.17.21", "5.0.0"},
			vulns:    []domain.Vulnerability{affectedBy("GHSA-1", between("", "4.17.21"))},
			want:     "4.17.21",
		},
		{
			name:      "version no vulnerability affects, not the first fix",
			installed: "1.2.0", requirement: "^1.2.0",
			versions: []string{"1.2.0", "1.2.3", "1.2.5", "1.2.6", "1.2.8"},
			vulns: []domain.Vulnerability{
				affectedBy("GHSA-1", between("1.0.0", "1.2.3")),
				affectedBy("GHSA-2", between("1.0.0", "1.2.6")),
			},
			want: "1.2.6",
		},
		{
			name:      "vulnerability introduced above the installed version",
			installed: "1.0.0", requirement: "^1.0.0",
			versions: []string{"1.0.0", "1.1.0", "1.1.1", "1.1.2"},
			vulns: []domain.Vulnerability{
				affectedBy("GHSA-1", between("", "1.1.0")),
				affectedBy("GHSA-2", between("1.1.0", "1.1.2")),
			},
			want: "1.1.2",
		},
		{
			name:      "within the major when the requirement allows no fix",
			installed: "1.2.0", requirement: "~1.2.0",
			versions: []string{"1.2.0", "1.2.1", "1.3.0", "2.0.0"},
			vulns:    []domain.Vulnerability{affectedBy("GHSA-1", between("", "1.3.0"))},
			want:     "1.3.0",
		},
		{
			name:      "within the minor below 1.0.0",
			installed: "0.2.0", requirement: "0.2.0",
			versions: []string{"0.2.0", "0.2.4", "0.3.0"},
			vulns:    []domain.Vulnerability{affectedBy("GHSA-1", between("", "0.2.4"))},
			want:     "0.2.4",
		},
		{
			name:      "next major when the current one has no fix, without pre-releases",
			installed: "1.4.0", requirement: "^1.4.0",
			versions: []string{"1.4.0", "1.5.0", "2.0.0-rc.1", "2.0.0", "2.1.0"},
			vulns:    []domain.Vulnerability{affectedBy("GHSA-1", between("", "2.0.0"))},
			want:     "2.0.0",
		},
		{
			name:      "pre-release the requirement allows",
			installed: "2.0.0-rc.1", requirement: "^2.0.0-rc.1",
			versions: []string{"2.0.0-rc.1", "2.0.0-rc.2", "2.0.0"},
			vulns:    []domain.Vulnerability{affectedBy("GHSA-1", between("", "2.0.0-rc.2"))},
			want:     "2.0.0-rc.2",
		},
		{
			name:      "above the last affected version",
			installed: "1.4.1", requirement: "1.4.1",
			versions: []string{"1.4.1", "1.4.2", "1.4.3"},
			vulns: []domain.Vulnerability{affectedBy("GHSA-1", domain.AffectedRange{Events: []domain.RangeEvent{
				event(domain.RangeEventKindIntroduced, "1.4.1"), event(domain.RangeEventKindLastAffected, "1.4.2"),
			}})},
			want: "1.4.3",
		},
		{
			name:      "listed versions",
			installed: "1.0.0", requirement: "^1.0.0",
			versions: []string{"1.0.0", "1.0.1", "1.0.2"},
			vulns:    []domain.Vulnerability{{ID: "GHSA-1", AffectedVersions: []string{"1.0.0", "1.0.1"}}},
			want:     "1.0.2",
		},
		{
			name:      "events out of order",
			installed: "1.0.0", requirement: "^1.0.0",
			versions: []string{"1.0.0", "1.2.0", "1.2.3"},
			vulns: []domain.Vulnerability{affectedBy("GHSA-1", domain.AffectedRange{Events: []domain.RangeEvent{
				event(domain.RangeEventKindFixed, "1.2.3"), event(domain.RangeEventKindIntroduced, "1.0.0"),
			}})},
			want: "1.2.3",
		},
		{
			name:      "several ranges and intervals",
			installed: "0.2.0", requirement: "^0.2.0",
			versions: []string{"0.2.0", "0.2.1", "1.0.0", "1.2.3"},
			vulns: []domain.Vulnerability{
				affectedBy("GHSA-1", between("", "0.2.1"), between("1.0.0", "1.2.3")),
				affectedBy("GHSA-2", domain.AffectedRange{Events: []domain.RangeEvent{
					event(domain.RangeEventKindIntroduced, ""), event(domain.RangeEventKindFixed, "0.0.9"),
					event(domain.RangeEventKindIntroduced, "0.3.0"), event(domain.RangeEventKindFixed, "0.4.0"),
				}}),
			},
			want: "0.2.1",
		},
		{
			name:      "repeated events",
			installed: "1.0.0", requirement: "^1.0.0",
			versions: []string{"1.0.0", "1.0.1", "1.0.2"},
			vulns: []domain.Vulnerability{affectedBy("GHSA-1", domain.AffectedRange{Events: []domain.RangeEvent{
				event(domain.RangeEventKindIntroduced, ""), event(domain.RangeEventKindIntroduced, ""),
				event(domain.RangeEventKindFixed, "1.0.2"), event(domain.RangeEventKindFixed, "1.0.2"),
			}})},
			want: "1.0.2",
		},
		{
			name:      "version at the limit",
			installed: "1.0.0", requirement: "^1.0.0",
			versions: []string{"1.0.0", "1.5.0", "2.0.0"},
			vulns: []domain.Vulnerability{affectedBy("GHSA-1", domain.AffectedRange{Events: []domain.RangeEvent{
				event(domain.RangeEventKindIntroduced, ""), event(domain.RangeEventKindLimit, "2.0.0"),
			}})},
			want: "2.0.0",
		},
		{
			name:      "deprecated version passed over",
			installed: "1.0.0", requirement: "^1.0.0",
			versions:   []string{"1.0.0", "1.0.1", "1.0.2"},
			deprecated: []string{"1.0.1"},
			vulns:      []domain.Vulnerability{affectedBy("GHSA-1", between("", "1.0.1"))},
			want:       "1.0.2",
		},
		{
			name:      "deprecated version when the requirement allows no other",
			installed: "1.0.0", requirement: "^1.0.0",
			versions:   []string{"1.0.0", "1.0.1", "2.0.0"},
			deprecated: []string{"1.0.1"},
			vulns:      []domain.Vulnerability{affectedBy("GHSA-1", between("", "1.0.1"))},
			want:       "1.0.1",
		},
		{
			name:      "no version without the vulnerability",
			installed: "1.0.0", requirement: "^1.0.0",
			versions: []string{"1.0.0", "1.1.0", "2.0.0"},
			vulns:    []domain.Vulnerability{affectedBy("GHSA-1", between("", ""))},
		},
		{
			name:      "no versions above the installed one",
			installed: "1.0.0", requirement: "^1.0.0",
			versions: []string{"0.9.0", "1.0.0"},
			vulns:    []domain.Vulnerability{affectedBy("GHSA-1", between("", "1.0.1"))},
		},
		{
			name:      "no vulnerabilities",
			installed: "1.0.0", requirement: "^1.0.0",
			versions: []string{"1.0.0", "1.0.1", "2.0.0"},
			want:     "1.0.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			metadata := domain.PackageMetadata{Versions: tt.versions, Deprecated: tt.deprecated}

			got, err := analysis.NearestSafeVersion(semver.NPM(), tt.installed, tt.requirement, metadata, tt.vulns)
			if err != nil {
				t.Fatalf("NearestSafeVersion error = %v", err)
			}
			if got != tt.want {
				t.Errorf("NearestSafeVersion = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNearestSafeVersionRejectsUnreadableVersions(t *testing.T) {
	tests := []struct {
		name      string
		installed string
		vulns     []domain.Vulnerability
	}{
		{name: "installed version", installed: "next", vulns: []domain.Vulnerability{affectedBy("GHSA-1", between("", "1.0.1"))}},
		{name: "event after the first version", installed: "1.0.0", vulns: []domain.Vulnerability{affectedBy("GHSA-1", between("", "1.0.x"))}},
		{name: "events to order", installed: "1.0.0", vulns: []domain.Vulnerability{affectedBy("GHSA-1", between("0.9.0", "1.0.x"))}},
		{name: "only event", installed: "1.0.0", vulns: []domain.Vulnerability{affectedBy("GHSA-1", domain.AffectedRange{
			Events: []domain.RangeEvent{event(domain.RangeEventKindLastAffected, "unknown")},
		})}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			metadata := domain.PackageMetadata{Versions: []string{"1.0.0", "1.0.1"}}

			got, err := analysis.NearestSafeVersion(semver.NPM(), tt.installed, "^1.0.0", metadata, tt.vulns)

			if !errors.Is(err, domain.ErrParse) || got != "" {
				t.Errorf("NearestSafeVersion = %q, %v, want no version and ErrParse", got, err)
			}
		})
	}
}

func TestNearestSafeVersionLeavesVulnerabilitiesAsGiven(t *testing.T) {
	vulns := []domain.Vulnerability{affectedBy("GHSA-1", domain.AffectedRange{Events: []domain.RangeEvent{
		event(domain.RangeEventKindFixed, "1.0.1"), event(domain.RangeEventKindIntroduced, ""),
	}})}
	metadata := domain.PackageMetadata{Versions: []string{"1.0.0", "1.0.1"}}

	if _, err := analysis.NearestSafeVersion(semver.NPM(), "1.0.0", "^1.0.0", metadata, vulns); err != nil {
		t.Fatalf("NearestSafeVersion error = %v", err)
	}

	if first := vulns[0].AffectedRanges[0].Events[0]; first.Kind != domain.RangeEventKindFixed {
		t.Errorf("first event = %#v, want the events of the argument in their order", first)
	}
}

func affectedBy(id string, ranges ...domain.AffectedRange) domain.Vulnerability {
	return domain.Vulnerability{ID: id, AffectedRanges: ranges}
}

func between(introduced, fixed string) domain.AffectedRange {
	events := []domain.RangeEvent{event(domain.RangeEventKindIntroduced, introduced)}
	if fixed != "" {
		events = append(events, event(domain.RangeEventKindFixed, fixed))
	}
	return domain.AffectedRange{Events: events}
}

func event(kind domain.RangeEventKind, version string) domain.RangeEvent {
	return domain.RangeEvent{Kind: kind, Version: version}
}
