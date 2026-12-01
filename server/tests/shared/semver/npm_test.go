package semver_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/semver"
)

var _ domain.VersionScheme = semver.NPM()

func TestLatestCompatibleFollowsNodeSemver(t *testing.T) {
	tests := []struct {
		requirement string
		version     string
		allowed     bool
	}{
		{requirement: "", version: "1.0.0", allowed: true},
		{requirement: "*", version: "1.2.3", allowed: true},
		{requirement: "x", version: "1.2.3", allowed: true},
		{requirement: ">=*", version: "0.2.4", allowed: true},
		{requirement: "1.0.0", version: "1.0.0", allowed: true},
		{requirement: "v1.2.3", version: "1.2.3", allowed: true},
		{requirement: "1.0.0", version: "1.0.1", allowed: false},
		{requirement: "=1.2.3", version: "1.2.3-beta", allowed: false},
		{requirement: ">=1.0.0", version: "1.0.0", allowed: true},
		{requirement: ">=1.0.0", version: "0.1.0", allowed: false},
		{requirement: ">1.0.0", version: "1.0.1", allowed: true},
		{requirement: ">1.0.0", version: "1.0.0", allowed: false},
		{requirement: "<=2.0.0", version: "2.0.0", allowed: true},
		{requirement: "<=2.0.0", version: "2.2.9", allowed: false},
		{requirement: "<2.0.0", version: "1.9999.9999", allowed: true},
		{requirement: "<2.0.0", version: "2.0.0", allowed: false},
		{requirement: ">= 1.0.0", version: "1.0.0", allowed: true},
		{requirement: "<\t2.0.0", version: "0.2.9", allowed: true},
		{requirement: ">=0.1.97", version: "v0.1.97", allowed: true},
		{requirement: ">=1.2", version: "1.2.8", allowed: true},
		{requirement: ">=1.2", version: "1.1.1", allowed: false},
		{requirement: ">1.2", version: "1.2.8", allowed: false},
		{requirement: "<1.2", version: "1.1.1", allowed: true},
		{requirement: "<1", version: "1.0.0", allowed: false},
		{requirement: "<=0.7.x", version: "0.7.2", allowed: true},
		{requirement: "<0.7.x", version: "0.7.2", allowed: false},
		{requirement: ">=0.7.x", version: "0.6.2", allowed: false},
		{requirement: "=0.7.x", version: "0.8.2", allowed: false},

		{requirement: "^1.2.3", version: "1.8.1", allowed: true},
		{requirement: "^1.2.3", version: "1.2.2", allowed: false},
		{requirement: "^1.2.3", version: "2.0.0", allowed: false},
		{requirement: "^1.2", version: "1.4.2", allowed: true},
		{requirement: "^1.2", version: "1.1.9", allowed: false},
		{requirement: "^0.1.2", version: "0.1.2", allowed: true},
		{requirement: "^0.1.2", version: "0.2.0", allowed: false},
		{requirement: "^0.1", version: "0.1.2", allowed: true},
		{requirement: "^0.0.1", version: "0.0.1", allowed: true},
		{requirement: "^0.0.1", version: "0.0.2", allowed: false},
		{requirement: "^0", version: "0.9.9", allowed: true},
		{requirement: "^0", version: "1.0.0", allowed: false},
		{requirement: "^x", version: "1.2.3", allowed: true},
		{requirement: "^1.2 ^1", version: "1.4.2", allowed: true},
		{requirement: "^1.2.3+build", version: "1.3.0", allowed: true},
		{requirement: "^1.2.3+build", version: "1.2.0", allowed: false},

		{requirement: "~1.2.3", version: "1.2.9", allowed: true},
		{requirement: "~1.2.3", version: "1.3.0", allowed: false},
		{requirement: "~2.4", version: "2.4.5", allowed: true},
		{requirement: "~2.4", version: "2.5.0", allowed: false},
		{requirement: "~2.4", version: "2.3.9", allowed: false},
		{requirement: "~1", version: "1.2.3", allowed: true},
		{requirement: "~1", version: "0.2.3", allowed: false},
		{requirement: "~0.0.1", version: "0.0.2", allowed: true},
		{requirement: "~0.0.1", version: "0.1.0", allowed: false},
		{requirement: "~x", version: "0.0.9", allowed: true},
		{requirement: "~ 1.0.3", version: "1.0.12", allowed: true},
		{requirement: "~>3.2.1", version: "3.2.2", allowed: true},
		{requirement: "~>3.2.1", version: "3.3.2", allowed: false},
		{requirement: "~>1", version: "2.2.3", allowed: false},
		{requirement: "~v0.5.4-pre", version: "0.5.5", allowed: true},

		{requirement: "1.0.0 - 2.0.0", version: "1.2.3", allowed: true},
		{requirement: "1.0.0 - 2.0.0", version: "2.2.3", allowed: false},
		{requirement: "1.2 - 2.3", version: "2.3.9", allowed: true},
		{requirement: "1.2 - 2.3", version: "2.4.0", allowed: false},
		{requirement: "1.2.3 - 2", version: "2.9.9", allowed: true},
		{requirement: "1.2.3 - 2", version: "3.0.0", allowed: false},
		{requirement: "x - 1.0.0", version: "0.9.7", allowed: true},
		{requirement: "1.2.3+asdf - 2.4.3+asdf", version: "1.2.3", allowed: true},

		{requirement: "0.1.20 || 1.2.4", version: "1.2.4", allowed: true},
		{requirement: "0.1.20 || 1.2.4", version: "1.2.3", allowed: false},
		{requirement: ">=0.2.3 || <0.0.1", version: "0.0.0", allowed: true},
		{requirement: ">=0.2.3 || <0.0.1", version: "0.2.2", allowed: false},
		{requirement: "1.2.x || 2.x", version: "2.1.3", allowed: true},
		{requirement: "1.2.x || 2.x", version: "1.1.3", allowed: false},
		{requirement: "^1.0.0 || ^2.0.0", version: "2.5.0", allowed: true},
		{requirement: "~1.2.1 >=1.2.3", version: "1.2.3", allowed: true},
		{requirement: "~1.2.1 >=1.2.3", version: "1.2.2", allowed: false},
		{requirement: ">=1.0.0 <1.1.0", version: "1.1.0", allowed: false},

		{requirement: "2.x.x", version: "2.1.3", allowed: true},
		{requirement: "2.x.x", version: "3.1.3", allowed: false},
		{requirement: "1.2.x", version: "1.2.3", allowed: true},
		{requirement: "1.2.x", version: "1.3.3", allowed: false},
		{requirement: "1.2.*", version: "1.2.3", allowed: true},
		{requirement: "2.*.*", version: "1.1.3", allowed: false},
		{requirement: "2", version: "2.1.2", allowed: true},
		{requirement: "2", version: "1.1.2", allowed: false},
		{requirement: "2.3", version: "2.3.1", allowed: true},
		{requirement: "2.3", version: "2.4.1", allowed: false},
		{requirement: "1.X", version: "1.5.0", allowed: true},

		{requirement: "^1.2.3-alpha", version: "1.2.3-pre", allowed: true},
		{requirement: "^1.2.3-alpha", version: "1.2.3-0", allowed: false},
		{requirement: "^0.0.1-alpha", version: "0.0.1", allowed: true},
		{requirement: "^1.2.3-rc2", version: "1.9.0", allowed: true},
		{requirement: "^1.2.3-rc2", version: "1.3.0-beta", allowed: false},
		{requirement: "1.2.3-pre+asdf - 2.4.3-pre+asdf", version: "1.2.3-pre.2", allowed: true},
		{requirement: "1.2.3-pre+asdf - 2.4.3-pre+asdf", version: "2.4.3-alpha", allowed: true},
		{requirement: "1.2.3+asdf - 2.4.3+asdf", version: "1.2.3-pre.2", allowed: false},
		{requirement: ">=1.0.0 <1.1.0-pre", version: "1.1.0-pre", allowed: false},
		{requirement: "~v0.5.4-beta", version: "0.5.4-alpha", allowed: false},
		{requirement: "*", version: "1.2.3-foo", allowed: false},
		{requirement: "^1.2.3", version: "1.2.3-pre", allowed: false},
		{requirement: "^1.2.3", version: "1.5.0-beta", allowed: false},
		{requirement: "^1.0.0", version: "2.0.0-rc1", allowed: false},
		{requirement: "<=1.2.3", version: "1.2.3-beta", allowed: false},
		{requirement: ">1.2", version: "1.3.0-beta", allowed: false},
		{requirement: "1.x", version: "1.0.0-a", allowed: false},
		{requirement: "1 - 2", version: "3.0.0-pre", allowed: false},
	}

	for _, tt := range tests {
		t.Run(tt.requirement+" @ "+tt.version, func(t *testing.T) {
			latest, err := semver.NPM().Latest(tt.requirement, []string{tt.version})
			if err != nil {
				t.Fatalf("Latest error = %v", err)
			}

			want := ""
			if tt.allowed {
				want = tt.version
			}
			if latest.Compatible != want {
				t.Errorf("Compatible = %q, want %q", latest.Compatible, want)
			}
		})
	}
}

func TestLatestPicksNewest(t *testing.T) {
	tests := []struct {
		name        string
		requirement string
		versions    []string
		want        domain.LatestVersions
	}{
		{
			name:        "unsorted list",
			requirement: "^1.2.0",
			versions:    []string{"1.4.2", "2.1.0", "1.2.0", "2.0.0", "1.10.0", "1.9.9"},
			want:        domain.LatestVersions{Stable: "2.1.0", Compatible: "1.10.0", SameMajor: "1.10.0", StableOutsideRequirement: true},
		},
		{
			name:        "pre-releases are not stable",
			requirement: "^1.0.0",
			versions:    []string{"1.0.0", "1.1.0", "2.0.0-rc.1", "1.2.0-beta.3"},
			want:        domain.LatestVersions{Stable: "1.1.0", Compatible: "1.1.0", SameMajor: "1.1.0", Prerelease: "2.0.0-rc.1", PrereleaseOutsideRequirement: true},
		},
		{
			name:        "pre-release of the required version is compatible",
			requirement: "^2.0.0-rc.1",
			versions:    []string{"1.9.0", "2.0.0-rc.1", "2.0.0-rc.2", "2.1.0-beta.1"},
			want:        domain.LatestVersions{Stable: "1.9.0", Compatible: "2.0.0-rc.2", Prerelease: "2.1.0-beta.1", PrereleaseOutsideRequirement: true},
		},
		{
			name:        "release outranks its pre-releases",
			requirement: "^2.0.0-rc.1",
			versions:    []string{"2.0.0-rc.2", "2.0.0", "2.0.0-rc.1"},
			want:        domain.LatestVersions{Stable: "2.0.0", Compatible: "2.0.0", SameMajor: "2.0.0"},
		},
		{
			name:        "only pre-releases published",
			requirement: "*",
			versions:    []string{"0.1.0-alpha.1", "0.1.0-alpha.2"},
			want:        domain.LatestVersions{Prerelease: "0.1.0-alpha.2"},
		},
		{
			name:        "numeric pre-release identifiers compare as numbers",
			requirement: ">=1.0.0-beta.2",
			versions:    []string{"1.0.0-beta.2", "1.0.0-beta.10", "1.0.0-beta.9"},
			want:        domain.LatestVersions{Compatible: "1.0.0-beta.10", Prerelease: "1.0.0-beta.10"},
		},
		{
			name:        "build metadata is stable and ignored in ordering",
			requirement: "^1.0.0",
			versions:    []string{"1.0.0+build.2", "1.0.1+build.1"},
			want:        domain.LatestVersions{Stable: "1.0.1+build.1", Compatible: "1.0.1+build.1", SameMajor: "1.0.1+build.1"},
		},
		{
			name:        "equal versions keep the first one",
			requirement: "^1.0.0",
			versions:    []string{"1.0.0+a", "1.0.0+b"},
			want:        domain.LatestVersions{Stable: "1.0.0+a", Compatible: "1.0.0+a"},
		},
		{
			name:        "strings that are not versions are skipped",
			requirement: "*",
			versions:    []string{"latest", "1.x", "*", "", "1.0.0.0", "1.2.3"},
			want:        domain.LatestVersions{Stable: "1.2.3", Compatible: "1.2.3"},
		},
		{
			name:        "unsatisfiable requirement",
			requirement: ">=1.2.3 <1.0.0",
			versions:    []string{"1.0.0", "1.2.3"},
			want:        domain.LatestVersions{Stable: "1.2.3"},
		},
		{
			name:        "version text is returned as given",
			requirement: "^1.0.0",
			versions:    []string{"v1.2.3", "1.0.0"},
			want:        domain.LatestVersions{Stable: "v1.2.3", Compatible: "v1.2.3", SameMajor: "v1.2.3"},
		},
		{
			name:        "nothing satisfies the requirement",
			requirement: "^3.0.0",
			versions:    []string{"1.0.0", "2.0.0"},
			want:        domain.LatestVersions{Stable: "2.0.0"},
		},
		{
			name:        "requirement with surrounding spaces",
			requirement: "  ~1.2.0  ",
			versions:    []string{"1.2.5", "1.3.0"},
			want:        domain.LatestVersions{Stable: "1.3.0", Compatible: "1.2.5", SameMajor: "1.3.0", StableOutsideRequirement: true},
		},
		{
			name:        "empty list",
			requirement: "^1.0.0",
			versions:    []string{},
			want:        domain.LatestVersions{},
		},
		{
			name:        "nil list",
			requirement: "^1.0.0",
			want:        domain.LatestVersions{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			latest, err := semver.NPM().Latest(tt.requirement, tt.versions)
			if err != nil {
				t.Fatalf("Latest error = %v", err)
			}
			if latest != tt.want {
				t.Errorf("Latest = %+v, want %+v", latest, tt.want)
			}
		})
	}
}

func TestLatestPrerelease(t *testing.T) {
	tests := []struct {
		name        string
		requirement string
		versions    []string
		want        string
		wantNewer   bool
	}{
		{name: "beyond the newest stable version", requirement: "^18.2.0", versions: []string{"18.3.1", "19.0.0", "19.1.0-rc.1"}, want: "19.1.0-rc.1", wantNewer: true},
		{name: "inside the range above the allowed versions", requirement: "^18.2.0", versions: []string{"18.3.1", "18.4.0-canary.1"}, want: "18.4.0-canary.1", wantNewer: true},
		{name: "older than the stable version", requirement: "^1.0.0", versions: []string{"1.0.0", "2.0.0-beta.1", "2.0.0"}, want: "", wantNewer: false},
		{name: "allowed by a pre-release requirement", requirement: "^2.0.0-rc.1", versions: []string{"1.9.0", "2.0.0-rc.2"}, want: "2.0.0-rc.2", wantNewer: false},
		{name: "beyond a range without published versions", requirement: "^1.0.0", versions: []string{"2.0.0-beta.1"}, want: "2.0.0-beta.1", wantNewer: true},
		{name: "inside a range without published versions", requirement: "^2.0.0", versions: []string{"2.5.0-beta.1"}, want: "2.5.0-beta.1", wantNewer: false},
		{name: "below a range without published versions", requirement: "^2.0.0", versions: []string{"2.0.0-beta.1"}, want: "2.0.0-beta.1", wantNewer: false},
		{name: "no versions", requirement: "^1.0.0", versions: []string{}, want: "", wantNewer: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			latest, err := semver.NPM().Latest(tt.requirement, tt.versions)
			if err != nil {
				t.Fatalf("Latest error = %v", err)
			}
			if latest.Prerelease != tt.want || latest.PrereleaseOutsideRequirement != tt.wantNewer {
				t.Errorf("Prerelease = %q, PrereleaseOutsideRequirement = %v, want %q, %v", latest.Prerelease, latest.PrereleaseOutsideRequirement, tt.want, tt.wantNewer)
			}
		})
	}
}

func TestLatestStableOutsideRequirement(t *testing.T) {
	tests := []struct {
		name        string
		requirement string
		versions    []string
		want        bool
	}{
		{name: "new major outside the range", requirement: "^18.2.0", versions: []string{"18.3.1", "19.0.0"}, want: true},
		{name: "stable inside the range", requirement: "^18.2.0", versions: []string{"18.2.0", "18.3.1"}, want: false},
		{name: "exact version behind stable", requirement: "1.2.3", versions: []string{"1.2.3", "1.2.4"}, want: true},
		{name: "stable equal to the exact version", requirement: "1.2.4", versions: []string{"1.2.3", "1.2.4"}, want: false},
		{name: "stable in a gap between alternatives", requirement: "1.x || 3.x", versions: []string{"1.9.0", "2.5.0"}, want: true},
		{name: "no allowed version, stable above the range", requirement: "^1.0.0", versions: []string{"2.1.0"}, want: true},
		{name: "no allowed version, stable below the range", requirement: "^5.0.0", versions: []string{"4.2.0"}, want: false},
		{name: "allowed pre-release newer than stable", requirement: "^2.0.0-rc.1", versions: []string{"1.9.0", "2.0.0-rc.2"}, want: false},
		{name: "upper bound below stable", requirement: "<2.0.0", versions: []string{"1.9.0", "2.0.0"}, want: true},
		{name: "unsatisfiable requirement", requirement: ">=1.2.3 <1.0.0", versions: []string{"1.0.0", "1.2.3"}, want: false},
		{name: "no stable version", requirement: "^1.0.0", versions: []string{"2.0.0-beta.1"}, want: false},
		{name: "no versions", requirement: "^1.0.0", versions: []string{}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			latest, err := semver.NPM().Latest(tt.requirement, tt.versions)
			if err != nil {
				t.Fatalf("Latest error = %v", err)
			}
			if latest.StableOutsideRequirement != tt.want {
				t.Errorf("StableOutsideRequirement = %v, want %v (Latest = %+v)", latest.StableOutsideRequirement, tt.want, latest)
			}
		})
	}
}

func TestLatestSameMajor(t *testing.T) {
	tests := []struct {
		name        string
		requirement string
		versions    []string
		want        string
	}{
		{name: "caret below a new major", requirement: "^18.2.0", versions: []string{"18.2.0", "18.3.1", "19.0.0"}, want: "18.3.1"},
		{name: "exact version", requirement: "18.2.0", versions: []string{"18.2.0", "18.3.1", "19.0.0"}, want: "18.3.1"},
		{name: "tilde narrower than the major", requirement: "~18.2.0", versions: []string{"18.2.5", "18.3.1", "19.0.0"}, want: "18.3.1"},
		{name: "lower bound", requirement: ">=17.0.0", versions: []string{"17.0.2", "18.3.1"}, want: "17.0.2"},
		{name: "partial version", requirement: "^18", versions: []string{"18.0.0", "18.3.1", "19.0.0"}, want: "18.3.1"},
		{name: "leading v", requirement: "v18.2.0", versions: []string{"18.3.1"}, want: "18.3.1"},
		{name: "written pre-release", requirement: "^2.0.0-rc.1", versions: []string{"1.9.0", "2.0.0", "2.1.0", "3.0.0"}, want: "2.1.0"},
		{name: "0.x keeps the minor", requirement: "^0.2.3", versions: []string{"0.2.3", "0.2.9", "0.3.0", "1.0.0"}, want: "0.2.9"},
		{name: "0.0.x keeps the minor", requirement: "0.0.3", versions: []string{"0.0.3", "0.0.4", "0.1.0"}, want: "0.0.4"},
		{name: "1.x crosses minors", requirement: "~1.2.0", versions: []string{"1.2.0", "1.9.0", "2.0.0"}, want: "1.9.0"},
		{name: "pre-releases are skipped", requirement: "^18.2.0", versions: []string{"18.2.0", "18.4.0-beta.1", "19.0.0"}, want: ""},
		{name: "nothing newer in the major", requirement: "^18.3.1", versions: []string{"18.3.1", "19.0.0"}, want: ""},
		{name: "only older versions", requirement: "^18.3.1", versions: []string{"18.0.0", "17.0.2"}, want: ""},
		{name: "range without one written version", requirement: ">=18 <20", versions: []string{"18.3.1", "19.0.0"}, want: ""},
		{name: "union", requirement: "^17.0.0 || ^18.0.0", versions: []string{"18.3.1"}, want: ""},
		{name: "wildcard", requirement: "*", versions: []string{"18.3.1"}, want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			latest, err := semver.NPM().Latest(tt.requirement, tt.versions)
			if err != nil {
				t.Fatalf("Latest error = %v", err)
			}
			if latest.SameMajor != tt.want {
				t.Errorf("SameMajor = %q, want %q (Latest = %+v)", latest.SameMajor, tt.want, latest)
			}
		})
	}
}

func TestVersionSpan(t *testing.T) {
	tests := []struct {
		requirement string
		want        string
	}{
		{requirement: "^1.2.3", want: "1.2.3"},
		{requirement: "~1.2.3", want: "1.2.3"},
		{requirement: "~>1.2.3", want: "1.2.3"},
		{requirement: ">=1.2.3", want: "1.2.3"},
		{requirement: "=1.2.3", want: "1.2.3"},
		{requirement: "1.2.3", want: "1.2.3"},
		{requirement: "^1", want: "1"},
		{requirement: "~1.2", want: "1.2"},
		{requirement: "v1.2.3", want: "1.2.3"},
		{requirement: "=v1.2.3", want: "1.2.3"},
		{requirement: ">= 1.2.3", want: "1.2.3"},
		{requirement: "  ^1.2.3  ", want: "1.2.3"},
		{requirement: "^2.0.0-rc.1", want: "2.0.0-rc.1"},
		{requirement: "1.2.3+build.5", want: "1.2.3+build.5"},
		{requirement: ""},
		{requirement: "*"},
		{requirement: "x"},
		{requirement: "1.x"},
		{requirement: "1.2.*"},
		{requirement: "^1.x"},
		{requirement: "<2.0.0"},
		{requirement: "<=2.0.0"},
		{requirement: ">1.0.0"},
		{requirement: ">=1.0.0 <2.0.0"},
		{requirement: "1.0.0 - 2.0.0"},
		{requirement: "^1.0.0 || ^2.0.0"},
		{requirement: "^^1.0.0"},
		{requirement: "1.2.3.4"},
		{requirement: "^1.0.0-a..b"},
		{requirement: "latest"},
	}

	for _, tt := range tests {
		t.Run(tt.requirement, func(t *testing.T) {
			span, ok := semver.NPM().VersionSpan(tt.requirement)

			got := ""
			if ok {
				got = tt.requirement[span.Start:span.End]
			}
			if ok != (tt.want != "") || got != tt.want {
				t.Errorf("VersionSpan(%q) = %q (ok %v), want %q", tt.requirement, got, ok, tt.want)
			}
		})
	}
}

func TestLatestRejectsInvalidRequirement(t *testing.T) {
	tests := []string{
		"latest",
		"^",
		">=",
		"1.2.3 -",
		"^^1.2.3",
		"1.2.3.4",
		">=1.0.0 - 2.0.0",
		"1.2.3 || foo",
	}

	for _, requirement := range tests {
		t.Run(requirement, func(t *testing.T) {
			_, err := semver.NPM().Latest(requirement, []string{"1.2.3"})

			if !errors.Is(err, domain.ErrParse) {
				t.Fatalf("Latest error = %v, want ErrParse", err)
			}
			if !strings.Contains(err.Error(), requirement) {
				t.Errorf("error %q does not name the requirement", err)
			}
		})
	}
}

func TestLatestRejectsRareFormsNodeSemverAccepts(t *testing.T) {
	tests := []string{
		"||",
		"1.2.3 ||",
		"1.0.0 - x",
		"1.x - *",
		"1.2.3beta",
	}

	for _, requirement := range tests {
		t.Run(requirement, func(t *testing.T) {
			_, err := semver.NPM().Latest(requirement, []string{"1.2.3"})

			if !errors.Is(err, domain.ErrParse) {
				t.Errorf("Latest error = %v, want ErrParse", err)
			}
		})
	}
}

func TestCompareOrdersVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{a: "1.2.3", b: "1.2.4", want: -1},
		{a: "1.10.0", b: "1.9.0", want: 1},
		{a: "2.0.0", b: "2.0.0", want: 0},
		{a: "2.0.0-rc.1", b: "2.0.0", want: -1},
		{a: "2.0.0-rc.10", b: "2.0.0-rc.2", want: 1},
		{a: "1.0.0+build.5", b: "1.0.0", want: 0},
		{a: "v1.0.0", b: "1.0.0", want: 0},
		{a: "1.2", b: "1.2.0", want: 0},
	}

	for _, tt := range tests {
		t.Run(tt.a+" vs "+tt.b, func(t *testing.T) {
			got, err := semver.NPM().Compare(tt.a, tt.b)
			if err != nil {
				t.Fatalf("Compare error = %v", err)
			}
			if sign(got) != tt.want {
				t.Errorf("Compare(%q, %q) = %d, want sign %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestCompareRejectsWhatIsNotOneVersion(t *testing.T) {
	for _, text := range []string{"", "latest", "1.x", "*", "^1.0.0", "1.2.3.4"} {
		t.Run(text, func(t *testing.T) {
			if _, err := semver.NPM().Compare(text, "1.0.0"); !errors.Is(err, domain.ErrParse) {
				t.Errorf("Compare(%q, 1.0.0) error = %v, want ErrParse", text, err)
			}
			if _, err := semver.NPM().Compare("1.0.0", text); !errors.Is(err, domain.ErrParse) {
				t.Errorf("Compare(1.0.0, %q) error = %v, want ErrParse", text, err)
			}
		})
	}
}

func TestUpgradesListsVersionsAboveInstalled(t *testing.T) {
	tests := []struct {
		name        string
		installed   string
		requirement string
		versions    []string
		want        domain.Upgrades
	}{
		{
			name:        "oldest first within and beyond the requirement",
			installed:   "4.17.15",
			requirement: "~4.17.0",
			versions:    []string{"5.0.0", "4.17.21", "4.18.0", "4.17.15", "4.17.14", "4.17.16"},
			want: domain.Upgrades{
				Allowed:   []string{"4.17.16", "4.17.21"},
				SameMajor: []string{"4.17.16", "4.17.21", "4.18.0"},
				Stable:    []string{"4.17.16", "4.17.21", "4.18.0", "5.0.0"},
			},
		},
		{
			name:        "minor line below 1.0.0",
			installed:   "0.2.3",
			requirement: "0.2.3",
			versions:    []string{"0.2.4", "0.3.0", "1.0.0"},
			want: domain.Upgrades{
				Allowed:   []string{},
				SameMajor: []string{"0.2.4"},
				Stable:    []string{"0.2.4", "0.3.0", "1.0.0"},
			},
		},
		{
			name:        "pre-releases only where the requirement allows them",
			installed:   "2.0.0-rc.1",
			requirement: "^2.0.0-rc.1",
			versions:    []string{"2.0.0-rc.2", "2.1.0-beta.1", "2.0.0", "3.0.0-alpha.1"},
			want: domain.Upgrades{
				Allowed:   []string{"2.0.0-rc.2", "2.0.0"},
				SameMajor: []string{"2.0.0"},
				Stable:    []string{"2.0.0"},
			},
		},
		{
			name:        "strings that are not versions left out",
			installed:   "1.0.0",
			requirement: "^1.0.0",
			versions:    []string{"latest", "1.x", "1.0.1", "garbage"},
			want: domain.Upgrades{
				Allowed:   []string{"1.0.1"},
				SameMajor: []string{"1.0.1"},
				Stable:    []string{"1.0.1"},
			},
		},
		{
			name:        "nothing above installed",
			installed:   "3.0.0",
			requirement: "^3.0.0",
			versions:    []string{"2.9.9", "3.0.0", "3.0.0+build"},
			want:        domain.Upgrades{Allowed: []string{}, SameMajor: []string{}, Stable: []string{}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := semver.NPM().Upgrades(tt.installed, tt.requirement, tt.versions)
			if err != nil {
				t.Fatalf("Upgrades error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Upgrades = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestUpgradesRejectsUnreadableInput(t *testing.T) {
	tests := []struct {
		name        string
		installed   string
		requirement string
	}{
		{name: "installed version", installed: "not-a-version", requirement: "^1.0.0"},
		{name: "installed range", installed: "1.x", requirement: "^1.0.0"},
		{name: "requirement", installed: "1.0.0", requirement: "1.0.0 - x"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := semver.NPM().Upgrades(tt.installed, tt.requirement, []string{"1.0.1"}); !errors.Is(err, domain.ErrParse) {
				t.Errorf("Upgrades error = %v, want ErrParse", err)
			}
		})
	}
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
