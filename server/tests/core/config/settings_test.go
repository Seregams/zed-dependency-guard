package config_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/config"
)

func TestDefaults(t *testing.T) {
	want := config.Settings{
		Updates:         config.Updates{Enabled: true, Prereleases: false, Diagnostic: config.LevelOff, Ignore: []config.PackageIgnore{}},
		Vulnerabilities: config.Vulnerabilities{Enabled: true, Diagnostic: config.LevelError, Ignore: []config.VulnerabilityIgnore{}},
	}
	if got := config.Default(); !got.Equal(want) {
		t.Errorf("Default = %+v, want %+v", got, want)
	}
}

func TestParseValidSettings(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want func(config.Settings) config.Settings
	}{
		{name: "nothing sent", raw: "", want: unchanged},
		{name: "null", raw: "null", want: unchanged},
		{name: "empty object", raw: "{}", want: unchanged},
		{name: "null section", raw: `{"updates": null}`, want: unchanged},
		{name: "null setting keeps its default", raw: `{"vulnerabilities": {"enabled": null}}`, want: unchanged},
		{
			name: "every setting",
			raw: `{
				"updates": {"enabled": false, "prereleases": true, "diagnostic": "warning"},
				"vulnerabilities": {"enabled": false, "diagnostic": "hint"}
			}`,
			want: func(config.Settings) config.Settings {
				return config.Settings{
					Updates:         config.Updates{Enabled: false, Prereleases: true, Diagnostic: config.LevelWarning, Ignore: []config.PackageIgnore{}},
					Vulnerabilities: config.Vulnerabilities{Enabled: false, Diagnostic: config.LevelHint, Ignore: []config.VulnerabilityIgnore{}},
				}
			},
		},
		{
			name: "one setting, the others keep their defaults",
			raw:  `{"updates": {"prereleases": true}}`,
			want: func(s config.Settings) config.Settings { s.Updates.Prereleases = true; return s },
		},
		{
			name: "diagnostics turned off",
			raw:  `{"vulnerabilities": {"diagnostic": "off"}}`,
			want: func(s config.Settings) config.Settings { s.Vulnerabilities.Diagnostic = config.LevelOff; return s },
		},
		{
			name: "info level",
			raw:  `{"updates": {"diagnostic": "info"}}`,
			want: func(s config.Settings) config.Settings { s.Updates.Diagnostic = config.LevelInfo; return s },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := config.Parse([]byte(tt.raw))
			if err != nil {
				t.Fatalf("Parse error = %v", err)
			}
			if want := tt.want(config.Default()); !got.Equal(want) {
				t.Errorf("Parse = %+v, want %+v", got, want)
			}
		})
	}
}

func TestParseKeepsDefaultsForWhatItCannotRead(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		want      func(config.Settings) config.Settings
		wantClass error
		wantText  string
	}{
		{
			name:      "settings not an object",
			raw:       `["updates"]`,
			want:      unchanged,
			wantClass: config.ErrInvalidValue,
			wantText:  `settings: invalid value ["updates"], want an object`,
		},
		{
			name:      "section not an object",
			raw:       `{"updates": true}`,
			want:      unchanged,
			wantClass: config.ErrInvalidValue,
			wantText:  "updates: invalid value true, want an object",
		},
		{
			name:      "flag not a boolean",
			raw:       `{"vulnerabilities": {"enabled": "no"}}`,
			want:      unchanged,
			wantClass: config.ErrInvalidValue,
			wantText:  `vulnerabilities.enabled: invalid value "no", want true or false`,
		},
		{
			name:      "unknown level",
			raw:       `{"updates": {"diagnostic": "warn"}}`,
			want:      unchanged,
			wantClass: config.ErrInvalidValue,
			wantText:  `updates.diagnostic: invalid value "warn", want one of "off", "hint", "info", "warning", "error"`,
		},
		{
			name:      "level in capitals",
			raw:       `{"vulnerabilities": {"diagnostic": "Warning"}}`,
			want:      unchanged,
			wantClass: config.ErrInvalidValue,
			wantText:  `vulnerabilities.diagnostic: invalid value "Warning"`,
		},
		{
			name:      "level not a string",
			raw:       `{"vulnerabilities": {"diagnostic": {"level": 1}}}`,
			want:      unchanged,
			wantClass: config.ErrInvalidValue,
			wantText:  `vulnerabilities.diagnostic: invalid value {"level":1}`,
		},
		{
			name:      "unknown section",
			raw:       `{"vulnerability": {"enabled": false}}`,
			want:      unchanged,
			wantClass: config.ErrUnknownSetting,
			wantText:  "vulnerability: unknown setting",
		},
		{
			name:      "unknown setting in a section",
			raw:       `{"vulnerabilities": {"prereleases": true}}`,
			want:      unchanged,
			wantClass: config.ErrUnknownSetting,
			wantText:  "vulnerabilities.prereleases: unknown setting",
		},
		{
			name: "the valid settings beside an invalid one apply",
			raw:  `{"updates": {"enabled": 0, "prereleases": true}, "vulnerabilities": {"enabled": false}}`,
			want: func(s config.Settings) config.Settings {
				s.Updates.Prereleases, s.Vulnerabilities.Enabled = true, false
				return s
			},
			wantClass: config.ErrInvalidValue,
			wantText:  "updates.enabled: invalid value 0, want true or false",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := config.Parse([]byte(tt.raw))

			if want := tt.want(config.Default()); !got.Equal(want) {
				t.Errorf("Parse = %+v, want %+v", got, want)
			}
			if !errors.Is(err, tt.wantClass) {
				t.Errorf("Parse error = %v, want one wrapping %v", err, tt.wantClass)
			}
			if err != nil && !strings.Contains(err.Error(), tt.wantText) {
				t.Errorf("Parse error = %q, want it to contain %q", err, tt.wantText)
			}
		})
	}
}

func TestParseListsEveryProblemInOrder(t *testing.T) {
	_, err := config.Parse([]byte(`{"vulnerabilities": {"enabled": 1}, "extra": 2, "updates": {"diagnostic": 3, "enabled": 4}}`))

	want := "extra: unknown setting\n" +
		"updates.diagnostic: invalid value 3, want one of \"off\", \"hint\", \"info\", \"warning\", \"error\"\n" +
		"updates.enabled: invalid value 4, want true or false\n" +
		"vulnerabilities.enabled: invalid value 1, want true or false"
	if err == nil || err.Error() != want {
		t.Errorf("Parse error = %q, want %q", err, want)
	}
}

func unchanged(s config.Settings) config.Settings {
	return s
}
