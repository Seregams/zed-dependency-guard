package versioning_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/languages/php/versioning"
)

var _ domain.VersionScheme = versioning.Composer()

func TestComposerCompatibleFollowsComposer(t *testing.T) {
	tests := []struct {
		requirement string
		version     string
		allowed     bool
	}{
		{requirement: "^1.2", version: "1.2.0", allowed: true},
		{requirement: "^1.2", version: "1.9.9", allowed: true},
		{requirement: "^1.2", version: "2.0.0", allowed: false},
		{requirement: "^1.2", version: "1.1.9", allowed: false},
		{requirement: "^1.2.3", version: "1.2.2", allowed: false},
		{requirement: "^0.3", version: "0.3.5", allowed: true},
		{requirement: "^0.3", version: "0.4.0", allowed: false},
		{requirement: "^0.0.3", version: "0.0.3", allowed: true},
		{requirement: "^0.0.3", version: "0.0.4", allowed: false},
		{requirement: "^0", version: "0.9.9", allowed: true},
		{requirement: "^0", version: "1.0.0", allowed: false},
		{requirement: "^v1.2", version: "v1.5.0", allowed: true},

		{requirement: "~1.2", version: "1.9.0", allowed: true},
		{requirement: "~1.2", version: "1.1.0", allowed: false},
		{requirement: "~1.2", version: "2.0.0", allowed: false},
		{requirement: "~1.2.3", version: "1.2.9", allowed: true},
		{requirement: "~1.2.3", version: "1.3.0", allowed: false},
		{requirement: "~1", version: "1.9.0", allowed: true},
		{requirement: "~1", version: "2.0.0", allowed: false},
		{requirement: "~1.2.3.4", version: "1.2.3.9", allowed: true},
		{requirement: "~1.2.3.4", version: "1.2.4.0", allowed: false},

		{requirement: "*", version: "5.0.0", allowed: true},
		{requirement: "v*", version: "0.0.1", allowed: true},
		{requirement: "*.*", version: "3.1.0", allowed: true},
		{requirement: "1.0.*", version: "1.0.9", allowed: true},
		{requirement: "1.0.*", version: "1.1.0", allowed: false},
		{requirement: "1.*", version: "1.5.0", allowed: true},
		{requirement: "1.*", version: "2.0.0", allowed: false},
		{requirement: "1.x", version: "1.5.0", allowed: true},
		{requirement: "1.0.X", version: "1.0.3", allowed: true},
		{requirement: "0.*", version: "0.5.0", allowed: true},
		{requirement: "0.*", version: "1.0.0", allowed: false},

		{requirement: "1.0", version: "1.0.0", allowed: true},
		{requirement: "1.0", version: "1.0.1", allowed: false},
		{requirement: "1.0.0", version: "v1.0.0", allowed: true},
		{requirement: "==1.0", version: "1.0.0", allowed: true},
		{requirement: "=1.0", version: "1.0.0", allowed: true},
		{requirement: "1.0.0+build", version: "1.0.0", allowed: true},
		{requirement: "1.0.5 as 1.0.0", version: "1.0.5", allowed: true},

		{requirement: ">=1.0", version: "1.0.0", allowed: true},
		{requirement: ">=1.0", version: "0.9.0", allowed: false},
		{requirement: ">1.0", version: "1.0.0", allowed: false},
		{requirement: ">1.0", version: "1.0.1", allowed: true},
		{requirement: "<2.0", version: "1.9.9", allowed: true},
		{requirement: "<2.0", version: "2.0.0", allowed: false},
		{requirement: "<=2.0", version: "2.0.0", allowed: true},
		{requirement: "!=1.5", version: "1.5.0", allowed: false},
		{requirement: "!=1.5", version: "1.6.0", allowed: true},
		{requirement: "<>1.5", version: "1.5.0", allowed: false},

		{requirement: ">=1.0 <2.0", version: "1.5.0", allowed: true},
		{requirement: ">=1.0 <2.0", version: "2.0.0", allowed: false},
		{requirement: ">=1.0,<2.0", version: "1.5.0", allowed: true},
		{requirement: ">=1.0,<2.0", version: "0.5.0", allowed: false},
		{requirement: ">=1.0, <2.0", version: "2.1.0", allowed: false},
		{requirement: ">= 1.0 < 2.0", version: "1.5.0", allowed: true},
		{requirement: ">= 1.0 < 2.0", version: "2.0.0", allowed: false},
		{requirement: "^1.0 !=1.5.0", version: "1.5.0", allowed: false},

		{requirement: "^1.0 || ^2.0", version: "2.5.0", allowed: true},
		{requirement: "^1.0 || ^2.0", version: "3.0.0", allowed: false},
		{requirement: "^1.0 | ^2.0", version: "2.5.0", allowed: true},
		{requirement: "^1.0||^2.0", version: "1.5.0", allowed: true},
		{requirement: ">=1.0 <1.5 || >=2.0", version: "1.7.0", allowed: false},
		{requirement: ">=1.0 <1.5 || >=2.0", version: "2.1.0", allowed: true},

		{requirement: "1.0 - 2.0", version: "2.0.5", allowed: true},
		{requirement: "1.0 - 2.0", version: "2.1.0", allowed: false},
		{requirement: "1.0 - 2.0", version: "0.9.0", allowed: false},
		{requirement: "1 - 2", version: "2.9.0", allowed: true},
		{requirement: "1.0.0 - 2.1.0", version: "2.1.0", allowed: true},
		{requirement: "1.0.0 - 2.1.0", version: "2.1.1", allowed: false},

		{requirement: "^1.0", version: "1.1.0-beta1", allowed: false},
		{requirement: "^1.0", version: "1.0.0-p1", allowed: true},
		{requirement: "^1.0@beta", version: "1.1.0-beta1", allowed: true},
		{requirement: "^1.0@beta", version: "1.1.0-RC1", allowed: true},
		{requirement: "^1.0@beta", version: "1.1.0-alpha1", allowed: false},
		{requirement: "^1.0@BETA", version: "1.1.0-beta1", allowed: true},
		{requirement: "^1.0@RC", version: "1.1.0-rc2", allowed: true},
		{requirement: "^1.0@dev", version: "1.1.0-alpha1", allowed: true},
		{requirement: "@dev", version: "2.0.0-alpha1", allowed: true},
		{requirement: "@stable", version: "1.0.0", allowed: true},
		{requirement: "@stable", version: "1.0.0-RC1", allowed: false},
		{requirement: "^2.0-beta", version: "2.0.0-beta2", allowed: true},
		{requirement: "^2.0-beta", version: "2.0.0-alpha1", allowed: false},
		{requirement: "2.0.0-beta1", version: "2.0.0-beta1", allowed: true},
		{requirement: "^2.0-b1", version: "2.0.0-beta2", allowed: true},
		{requirement: ">=1.0dev", version: "1.1.0-alpha1", allowed: true},
		{requirement: "20220701", version: "20220701", allowed: true},
		{requirement: "^20220701", version: "20220801", allowed: false},
		{requirement: ">=1.0 <2.0-beta", version: "1.9.0-alpha1", allowed: false},
		{requirement: ">=1.0 <2.0-beta", version: "1.9.0-beta1", allowed: true},
		{requirement: ">=1.0@beta", version: "1.0.0-beta1", allowed: true},
		{requirement: "<2.0", version: "2.0.0-RC1", allowed: false},
		{requirement: "^1.0 || ^2.0@beta", version: "2.0.0-beta1", allowed: true},
		{requirement: "1.0.0", version: "1.0.0-p1", allowed: false},
	}

	for _, tt := range tests {
		t.Run(tt.requirement+" @ "+tt.version, func(t *testing.T) {
			latest, err := versioning.Composer().Latest(tt.requirement, []string{tt.version})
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

func TestComposerLatestPicksNewest(t *testing.T) {
	tests := []struct {
		name        string
		requirement string
		versions    []string
		want        domain.LatestVersions
	}{
		{
			name:        "within the caret and above it",
			requirement: "^6.4",
			versions:    []string{"v6.3.0", "v6.4.1", "v6.4.12", "v7.0.0-RC1", "v7.1.3", "v6.4.9"},
			want:        domain.LatestVersions{Stable: "v7.1.3", Compatible: "v6.4.12", SameMajor: "v6.4.12", StableOutsideRequirement: true},
		},
		{
			name:        "branches and other strings are no candidates",
			requirement: "*@dev",
			versions:    []string{"dev-main", "2.x-dev", "1.0.x-dev", "master", "latest", "", "1.0.0"},
			want:        domain.LatestVersions{Stable: "1.0.0", Compatible: "1.0.0"},
		},
		{
			name:        "the first of equal versions wins",
			requirement: "^1.0",
			versions:    []string{"v1.0.0", "1.0.0", "1.0"},
			want:        domain.LatestVersions{Stable: "v1.0.0", Compatible: "v1.0.0"},
		},
		{
			name:        "a patch release is newer than its release",
			requirement: "1.0.*",
			versions:    []string{"1.0.0", "1.0.0-p1"},
			want:        domain.LatestVersions{Stable: "1.0.0-p1", Compatible: "1.0.0-p1"},
		},
		{
			name:        "only pre-releases",
			requirement: "^2.0",
			versions:    []string{"2.0.0-alpha1", "2.0.0-beta1"},
			want:        domain.LatestVersions{Prerelease: "2.0.0-beta1"},
		},
		{
			name:        "four-number versions",
			requirement: "~1.2.3.4",
			versions:    []string{"1.2.3.4", "1.2.3.10", "1.2.4.0"},
			want:        domain.LatestVersions{Stable: "1.2.4.0", Compatible: "1.2.3.10", SameMajor: "1.2.4.0", StableOutsideRequirement: true},
		},
		{
			name:        "date-based versions",
			requirement: ">=2022.07",
			versions:    []string{"2021.12", "2022.07", "2023.01"},
			want:        domain.LatestVersions{Stable: "2023.01", Compatible: "2023.01"},
		},
		{
			name:        "no versions",
			requirement: "^1.0",
			versions:    []string{},
			want:        domain.LatestVersions{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			latest, err := versioning.Composer().Latest(tt.requirement, tt.versions)
			if err != nil {
				t.Fatalf("Latest error = %v", err)
			}
			if latest != tt.want {
				t.Errorf("Latest = %+v, want %+v", latest, tt.want)
			}
		})
	}
}

func TestComposerLatestPrerelease(t *testing.T) {
	tests := []struct {
		name        string
		requirement string
		versions    []string
		want        string
		wantNewer   bool
	}{
		{name: "newer than the stable version, beyond the caret", requirement: "^1.0", versions: []string{"1.5.0", "2.0.0-RC1"}, want: "2.0.0-RC1", wantNewer: true},
		{name: "inside the range but not stable enough", requirement: "^2.0", versions: []string{"2.0.5", "2.1.0-beta1"}, want: "2.1.0-beta1", wantNewer: true},
		{name: "admitted by a stability flag", requirement: "^2.0@beta", versions: []string{"2.0.5", "2.1.0-beta1"}, want: "2.1.0-beta1", wantNewer: false},
		{name: "older than the stable version", requirement: "^1.0", versions: []string{"1.5.0", "2.0.0-beta1", "2.0.0"}, want: "", wantNewer: false},
		{name: "dev release", requirement: "^1.0", versions: []string{"1.5.0", "2.0.0-dev"}, want: "2.0.0-dev", wantNewer: true},
		{name: "beyond a range without published versions", requirement: "^1.0", versions: []string{"2.0.0-alpha1"}, want: "2.0.0-alpha1", wantNewer: true},
		{name: "inside a range without published versions", requirement: "^2.0", versions: []string{"2.5.0-beta1"}, want: "2.5.0-beta1", wantNewer: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			latest, err := versioning.Composer().Latest(tt.requirement, tt.versions)
			if err != nil {
				t.Fatalf("Latest error = %v", err)
			}
			if latest.Prerelease != tt.want || latest.PrereleaseOutsideRequirement != tt.wantNewer {
				t.Errorf("Prerelease = %q, PrereleaseOutsideRequirement = %v, want %q, %v", latest.Prerelease, latest.PrereleaseOutsideRequirement, tt.want, tt.wantNewer)
			}
		})
	}
}

func TestComposerLatestStableOutsideRequirement(t *testing.T) {
	tests := []struct {
		name        string
		requirement string
		versions    []string
		want        bool
	}{
		{name: "new major", requirement: "^1.0", versions: []string{"1.5.0", "2.0.0"}, want: true},
		{name: "stable allowed", requirement: "^1.0", versions: []string{"1.0.0", "1.5.0"}, want: false},
		{name: "nothing allowed published, stable above", requirement: "^1.0", versions: []string{"2.0.0"}, want: true},
		{name: "nothing allowed published, stable below", requirement: "^3.0", versions: []string{"1.0.0", "2.0.0"}, want: false},
		{name: "no lower bound", requirement: "<2.0", versions: []string{"3.0.0"}, want: true},
		{name: "any version", requirement: "*", versions: []string{"3.0.0"}, want: false},
		{name: "only pre-releases", requirement: "^1.0", versions: []string{"2.0.0-beta1"}, want: false},
		{name: "lowest of the alternatives", requirement: "^2.0 || ^4.0", versions: []string{"3.0.0"}, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			latest, err := versioning.Composer().Latest(tt.requirement, tt.versions)
			if err != nil {
				t.Fatalf("Latest error = %v", err)
			}
			if latest.StableOutsideRequirement != tt.want {
				t.Errorf("StableOutsideRequirement = %v, want %v (Latest = %+v)", latest.StableOutsideRequirement, tt.want, latest)
			}
		})
	}
}

func TestComposerLatestSameMajor(t *testing.T) {
	versions := []string{"0.3.1", "0.3.9", "0.4.2", "1.2.0", "1.3.0-beta1", "1.9.0", "2.0.0"}
	tests := []struct {
		requirement string
		want        string
	}{
		{requirement: "^1.2", want: "1.9.0"},
		{requirement: "1.2.0", want: "1.9.0"},
		{requirement: "~1.2.0", want: "1.9.0"},
		{requirement: "v1.2", want: "1.9.0"},
		{requirement: "^0.3.1", want: "0.3.9"},
		{requirement: "^1.9", want: ""},
		{requirement: "^2.0", want: ""},
		{requirement: ">=1.0 <2.0"},
		{requirement: "1.*"},
		{requirement: "~1.2"},
	}

	for _, tt := range tests {
		t.Run(tt.requirement, func(t *testing.T) {
			latest, err := versioning.Composer().Latest(tt.requirement, versions)
			if err != nil {
				t.Fatalf("Latest error = %v", err)
			}
			if latest.SameMajor != tt.want {
				t.Errorf("SameMajor = %q, want %q (Latest = %+v)", latest.SameMajor, tt.want, latest)
			}
		})
	}
}

func TestComposerVersionSpan(t *testing.T) {
	tests := []struct {
		requirement string
		want        string
	}{
		{requirement: "^1.2", want: "1.2"},
		{requirement: "^1.2.3", want: "1.2.3"},
		{requirement: "~1.2.3", want: "1.2.3"},
		{requirement: "~1.2.3.4", want: "1.2.3.4"},
		{requirement: ">=1.0", want: "1.0"},
		{requirement: "=1.0", want: "1.0"},
		{requirement: "==1.0", want: "1.0"},
		{requirement: "1.0.0", want: "1.0.0"},
		{requirement: "v1.0.0", want: "1.0.0"},
		{requirement: "^v1.2", want: "1.2"},
		{requirement: ">= 1.0", want: "1.0"},
		{requirement: " ^1.0 ", want: "1.0"},
		{requirement: "^1.0@beta", want: "1.0"},
		{requirement: "^2.0-beta1", want: "2.0-beta1"},
		{requirement: "1.0.0-RC2", want: "1.0.0-RC2"},
		{requirement: "~1.2"},
		{requirement: "~1"},
		{requirement: "~>1.2.3"},
		{requirement: ">1.0"},
		{requirement: "<2.0"},
		{requirement: "!=1.0"},
		{requirement: "*"},
		{requirement: "1.0.*"},
		{requirement: "^1.0 || ^2.0"},
		{requirement: ">=1.0 <2.0"},
		{requirement: "1.0 - 2.0"},
		{requirement: "dev-main"},
		{requirement: "2.x-dev"},
		{requirement: "1.0.0-dev"},
		{requirement: "1.2.3.4.5"},
		{requirement: ""},
	}

	for _, tt := range tests {
		t.Run(tt.requirement, func(t *testing.T) {
			span, ok := versioning.Composer().VersionSpan(tt.requirement)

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

func TestComposerLatestRejectsUnsupportedRequirement(t *testing.T) {
	tests := []string{
		"dev-main",
		"dev-main as 1.0.x-dev",
		"dev-feature#abc123",
		"2.x-dev",
		"1.0.x-dev",
		"master",
		"~>1.0",
		"",
		"^1.0 ||",
		">=",
		"latest",
		"^1.0 || dev-main",
		"1.2.3.4.5",
		"1.0,,2.0",
		"^99999999999999999999",
	}

	for _, requirement := range tests {
		t.Run(requirement, func(t *testing.T) {
			_, err := versioning.Composer().Latest(requirement, []string{"1.0.0"})

			if !errors.Is(err, domain.ErrParse) {
				t.Fatalf("Latest error = %v, want ErrParse", err)
			}
			if !strings.Contains(err.Error(), requirement) {
				t.Errorf("error %q does not name the requirement", err)
			}
		})
	}
}

func TestComposerCompareOrdersVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{a: "1.0.0-dev", b: "1.0.0-alpha1", want: -1},
		{a: "1.0.0-alpha1", b: "1.0.0-a2", want: -1},
		{a: "1.0.0-a2", b: "1.0.0-beta1", want: -1},
		{a: "1.0.0-beta", b: "1.0.0-beta1", want: -1},
		{a: "1.0.0-beta1-dev", b: "1.0.0-beta1", want: -1},
		{a: "1.0.0-b2", b: "1.0.0-RC1", want: -1},
		{a: "1.0.0-RC1", b: "1.0.0-rc2", want: -1},
		{a: "1.0.0-rc2", b: "1.0.0", want: -1},
		{a: "1.0.0", b: "1.0.0-p1", want: -1},
		{a: "1.0.0-pl1", b: "1.0.0-patch2", want: -1},
		{a: "1.0.0-patch2", b: "1.0.0.1", want: -1},
		{a: "1.0.0.1", b: "1.0.1", want: -1},
		{a: "1.10.0", b: "1.9.0", want: 1},
		{a: "10.0.0", b: "9.99.99", want: 1},
		{a: "1.2", b: "1.2.0", want: 0},
		{a: "v1.2.0.0", b: "1.2", want: 0},
		{a: "V1.0.0", b: "1.0.0", want: 0},
		{a: "1.0.0+build.5", b: "1.0.0", want: 0},
		{a: "1.0.0-beta.2", b: "1.0.0-beta2", want: 0},
		{a: "1.0.0-RC1", b: "1.0.0-rc1", want: 0},
		{a: "1.0.0-stable", b: "1.0.0", want: 0},
		{a: "2022.07", b: "2022.7", want: 0},
		{a: "1.0.0 as 2.0.0", b: "1.0.0", want: 0},
		{a: "1.0.0@beta", b: "1.0.0", want: 0},
		{a: "01.2.3", b: "1.2.3", want: 0},
		{a: "1.0.0-Stable", b: "1.0.0-dev", want: -1},
		{a: "2022.07.01.0.1", b: "2022.7.1.0-RC1", want: 1},
		{a: "20220701", b: "2022.07.01", want: 1},
	}

	for _, tt := range tests {
		t.Run(tt.a+" vs "+tt.b, func(t *testing.T) {
			got, err := versioning.Composer().Compare(tt.a, tt.b)
			if err != nil {
				t.Fatalf("Compare error = %v", err)
			}
			if sign(got) != tt.want {
				t.Errorf("Compare(%q, %q) = %d, want sign %d", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestComposerCompareRejectsWhatIsNotOneRelease(t *testing.T) {
	for _, text := range []string{"", "dev-main", "2.x-dev", "1.0.x-dev", "master", "1.x", "*", "^1.0", "latest", "1.2.3.4.5"} {
		t.Run(text, func(t *testing.T) {
			if _, err := versioning.Composer().Compare(text, "1.0.0"); !errors.Is(err, domain.ErrParse) {
				t.Errorf("Compare(%q, 1.0.0) error = %v, want ErrParse", text, err)
			}
			if _, err := versioning.Composer().Compare("1.0.0", text); !errors.Is(err, domain.ErrParse) {
				t.Errorf("Compare(1.0.0, %q) error = %v, want ErrParse", text, err)
			}
		})
	}
}

func TestComposerUpgradesListsVersionsAboveInstalled(t *testing.T) {
	versions := []string{"v2.1.0", "1.1.0", "1.2.0", "2.1.0-RC1", "1.3.0", "1.3.0-beta1", "2.0.0", "1.2.1", "dev-main"}
	tests := []struct {
		name        string
		installed   string
		requirement string
		want        domain.Upgrades
	}{
		{
			name:      "caret",
			installed: "1.2.0", requirement: "^1.2",
			want: domain.Upgrades{
				Allowed:   []string{"1.2.1", "1.3.0"},
				SameMajor: []string{"1.2.1", "1.3.0"},
				Stable:    []string{"1.2.1", "1.3.0", "2.0.0", "v2.1.0"},
			},
		},
		{
			name:      "stability flag",
			installed: "1.2.0", requirement: "^1.2@beta",
			want: domain.Upgrades{
				Allowed:   []string{"1.2.1", "1.3.0-beta1", "1.3.0"},
				SameMajor: []string{"1.2.1", "1.3.0"},
				Stable:    []string{"1.2.1", "1.3.0", "2.0.0", "v2.1.0"},
			},
		},
		{
			name:      "installed with a v",
			installed: "v2.0.0", requirement: "^2.0",
			want: domain.Upgrades{
				Allowed:   []string{"v2.1.0"},
				SameMajor: []string{"v2.1.0"},
				Stable:    []string{"v2.1.0"},
			},
		},
		{
			name:      "installed pre-release",
			installed: "2.1.0-RC1", requirement: "^2.1@RC",
			want: domain.Upgrades{Allowed: []string{"v2.1.0"}, SameMajor: []string{"v2.1.0"}, Stable: []string{"v2.1.0"}},
		},
		{
			name:      "newest installed",
			installed: "2.1.0", requirement: "^2.0",
			want: domain.Upgrades{Allowed: []string{}, SameMajor: []string{}, Stable: []string{}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := versioning.Composer().Upgrades(tt.installed, tt.requirement, versions)
			if err != nil {
				t.Fatalf("Upgrades error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Upgrades = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestComposerUpgradesSameMajorBelowOne(t *testing.T) {
	got, err := versioning.Composer().Upgrades("0.3.1", "^0.3", []string{"0.3.2", "0.4.0", "1.0.0"})
	if err != nil {
		t.Fatalf("Upgrades error = %v", err)
	}
	if want := []string{"0.3.2"}; !reflect.DeepEqual(got.SameMajor, want) {
		t.Errorf("SameMajor = %v, want %v", got.SameMajor, want)
	}
}

func TestComposerUpgradesRejectsUnreadableInput(t *testing.T) {
	tests := []struct {
		name        string
		installed   string
		requirement string
	}{
		{name: "installed branch", installed: "dev-main", requirement: "^1.0"},
		{name: "installed branch alias", installed: "1.x-dev", requirement: "^1.0"},
		{name: "installed garbage", installed: "not-a-version", requirement: "^1.0"},
		{name: "requirement", installed: "1.0.0", requirement: "dev-main"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := versioning.Composer().Upgrades(tt.installed, tt.requirement, []string{"1.0.1"}); !errors.Is(err, domain.ErrParse) {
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
