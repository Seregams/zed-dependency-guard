package config_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/config"
)

func TestParseIgnores(t *testing.T) {
	settings, err := config.Parse([]byte(`{
		"updates": {"ignore": [
			{"package": "react", "reason": "Stays on 18 for the router", "until": "2026-12-31"},
			{"package": "  @types/node  "}
		]},
		"vulnerabilities": {"ignore": [
			{"id": "GHSA-aaaa-bbbb-cccc", "reason": "Not reachable", "until": null},
			{"id": "CVE-2026-1001", "until": "2027-02-28"}
		]}
	}`))
	if err != nil {
		t.Fatalf("Parse error = %v", err)
	}

	wantPackages := []config.PackageIgnore{
		{Package: "react", Ignore: config.Ignore{Reason: "Stays on 18 for the router", Until: config.Date{Year: 2026, Month: time.December, Day: 31}}},
		{Package: "@types/node"},
	}
	wantVulnerabilities := []config.VulnerabilityIgnore{
		{ID: "GHSA-aaaa-bbbb-cccc", Ignore: config.Ignore{Reason: "Not reachable"}},
		{ID: "CVE-2026-1001", Ignore: config.Ignore{Until: config.Date{Year: 2027, Month: time.February, Day: 28}}},
	}
	if !reflect.DeepEqual(settings.Updates.Ignore, wantPackages) {
		t.Errorf("updates.ignore = %+v\nwant %+v", settings.Updates.Ignore, wantPackages)
	}
	if !reflect.DeepEqual(settings.Vulnerabilities.Ignore, wantVulnerabilities) {
		t.Errorf("vulnerabilities.ignore = %+v\nwant %+v", settings.Vulnerabilities.Ignore, wantVulnerabilities)
	}
}

func TestParseIgnoresLeavesOutWhatWouldIgnoreTooMuch(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		want      []config.PackageIgnore
		wantClass error
		wantText  string
	}{
		{
			name:      "not a list",
			raw:       `{"ignore": {"package": "react"}}`,
			want:      []config.PackageIgnore{},
			wantClass: config.ErrInvalidValue,
			wantText:  `updates.ignore: invalid value {"package":"react"}, want a list`,
		},
		{
			name:      "entry not an object",
			raw:       `{"ignore": ["react", {"package": "vue"}]}`,
			want:      []config.PackageIgnore{{Package: "vue"}},
			wantClass: config.ErrInvalidValue,
			wantText:  `updates.ignore[0]: invalid value "react", want an object`,
		},
		{
			name:      "name missing",
			raw:       `{"ignore": [{"reason": "old"}]}`,
			want:      []config.PackageIgnore{},
			wantClass: config.ErrInvalidValue,
			wantText:  "updates.ignore[0]: invalid value: package is missing",
		},
		{
			name:      "name blank",
			raw:       `{"ignore": [{"package": " "}]}`,
			want:      []config.PackageIgnore{},
			wantClass: config.ErrInvalidValue,
			wantText:  `updates.ignore[0].package: invalid value " ", want a non-empty string`,
		},
		{
			name:      "date that does not exist",
			raw:       `{"ignore": [{"package": "react", "until": "2026-02-30"}]}`,
			want:      []config.PackageIgnore{},
			wantClass: config.ErrInvalidValue,
			wantText:  `updates.ignore[0].until: invalid value "2026-02-30", want a date as YYYY-MM-DD`,
		},
		{
			name:      "date in another format",
			raw:       `{"ignore": [{"package": "react", "until": "31.12.2026"}]}`,
			want:      []config.PackageIgnore{},
			wantClass: config.ErrInvalidValue,
			wantText:  `updates.ignore[0].until: invalid value "31.12.2026"`,
		},
		{
			name:      "reason not a string keeps the ignore",
			raw:       `{"ignore": [{"package": "react", "reason": 42}]}`,
			want:      []config.PackageIgnore{{Package: "react"}},
			wantClass: config.ErrInvalidValue,
			wantText:  "updates.ignore[0].reason: invalid value 42, want a string",
		},
		{
			name:      "unknown member keeps the ignore",
			raw:       `{"ignore": [{"package": "react", "expires": "2026-12-31"}]}`,
			want:      []config.PackageIgnore{{Package: "react"}},
			wantClass: config.ErrUnknownSetting,
			wantText:  "updates.ignore[0].expires: unknown setting",
		},
		{
			name:      "the name of the other list",
			raw:       `{"ignore": [{"id": "GHSA-aaaa-bbbb-cccc"}]}`,
			want:      []config.PackageIgnore{},
			wantClass: config.ErrUnknownSetting,
			wantText:  "updates.ignore[0].id: unknown setting",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			settings, err := config.Parse([]byte(`{"updates": ` + tt.raw + `}`))

			if !reflect.DeepEqual(settings.Updates.Ignore, tt.want) {
				t.Errorf("updates.ignore = %+v, want %+v", settings.Updates.Ignore, tt.want)
			}
			if !errors.Is(err, tt.wantClass) || !strings.Contains(err.Error(), tt.wantText) {
				t.Errorf("Parse error = %v, want one wrapping %v with %q", err, tt.wantClass, tt.wantText)
			}
		})
	}
}

func TestIgnoreActiveAt(t *testing.T) {
	lastDay := config.Ignore{Until: config.Date{Year: 2026, Month: time.December, Day: 31}}
	tests := []struct {
		name   string
		ignore config.Ignore
		now    time.Time
		want   bool
	}{
		{name: "before the last day", ignore: lastDay, now: time.Date(2026, time.November, 13, 9, 0, 0, 0, time.Local), want: true},
		{name: "first moment of the last day", ignore: lastDay, now: time.Date(2026, time.December, 31, 0, 0, 0, 0, time.Local), want: true},
		{name: "last moment of the last day", ignore: lastDay, now: time.Date(2026, time.December, 31, 23, 59, 59, 999, time.Local), want: true},
		{name: "the day after", ignore: lastDay, now: time.Date(2027, time.January, 1, 0, 0, 0, 0, time.Local), want: false},
		{name: "no end date", ignore: config.Ignore{}, now: time.Date(2099, time.January, 1, 0, 0, 0, 0, time.Local), want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ignore.ActiveAt(tt.now); got != tt.want {
				t.Errorf("ActiveAt(%v) = %v, want %v", tt.now, got, tt.want)
			}
		})
	}
}

func TestIgnoreExpires(t *testing.T) {
	ignore := config.Ignore{Until: config.Date{Year: 2026, Month: time.December, Day: 31}}

	if got, want := ignore.Expires(), time.Date(2027, time.January, 1, 0, 0, 0, 0, time.Local); !got.Equal(want) {
		t.Errorf("Expires = %v, want %v", got, want)
	}
	if got := (config.Ignore{}).Expires(); !got.IsZero() {
		t.Errorf("Expires without an end date = %v, want zero", got)
	}
	if got := ignore.Until.String(); got != "2026-12-31" {
		t.Errorf("Until = %q, want 2026-12-31", got)
	}
}

func TestSettingsEqual(t *testing.T) {
	withIgnore := func(name string) config.Settings {
		s := config.Default()
		s.Updates.Ignore = []config.PackageIgnore{{Package: name}}
		return s
	}

	if !withIgnore("react").Equal(withIgnore("react")) {
		t.Error("Equal = false for the same ignores, want true")
	}
	if withIgnore("react").Equal(withIgnore("vue")) {
		t.Error("Equal = true for different ignores, want false")
	}
	parsed, _ := config.Parse([]byte(`{"updates": {"ignore": []}}`))
	if !parsed.Equal(config.Default()) {
		t.Error("Equal = false for an empty ignore list and the defaults, want true")
	}
}
