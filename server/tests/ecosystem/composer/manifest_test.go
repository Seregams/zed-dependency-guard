package composer_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/composer"
	"github.com/Seregams/zed-dependency-guard/server/internal/jsonpos"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/golden"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/manifestview"
)

func TestParseGolden(t *testing.T) {
	inputs, err := filepath.Glob(filepath.Join(manifestFixtures, "*"+manifestSuffix))
	if err != nil || len(inputs) == 0 {
		t.Fatalf("find fixtures: %v (found %d)", err, len(inputs))
	}

	for _, input := range inputs {
		name := strings.TrimSuffix(filepath.Base(input), manifestSuffix)
		t.Run(name, func(t *testing.T) {
			text := readFixture(t, input)

			manifest, err := composer.ManifestParser{}.Parse(t.Context(), domain.ManifestSource{Path: manifestPath, Text: text})
			if err != nil {
				t.Fatalf("Parse error = %v", err)
			}

			golden.AssertJSON(t, filepath.Join(manifestFixtures, name+goldenSuffix), manifestview.JSON(t, text, manifest))
		})
	}
}

func TestParseLeavesPackageManagerEmpty(t *testing.T) {
	text := `{"packageManager": "composer@2.8.0", "require": {"php": ">=8.1"}}`

	manifest, err := composer.ManifestParser{}.Parse(t.Context(), domain.ManifestSource{Path: manifestPath, Text: text})

	if err != nil || manifest.PackageManager != "" {
		t.Errorf("Parse = package manager %q, error %v; want none: Composer has no such field", manifest.PackageManager, err)
	}
}

func TestParseRejectsInvalidManifest(t *testing.T) {
	tests := []struct {
		name       string
		text       string
		wantOffset int
	}{
		{name: "missing comma", text: readFixture(t, filepath.Join(manifestFixtures, "invalid", "missing-comma"+manifestSuffix)), wantOffset: 40},
		{name: "empty file", text: "", wantOffset: 0},
		{name: "array instead of object", text: `[]`, wantOffset: -1},
		{name: "string instead of object", text: `"symfony/console"`, wantOffset: -1},
		{name: "null instead of object", text: `null`, wantOffset: -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := composer.ManifestParser{}.Parse(t.Context(), domain.ManifestSource{Path: manifestPath, Text: tt.text})

			if !errors.Is(err, domain.ErrParse) {
				t.Fatalf("Parse error = %v, want ErrParse", err)
			}
			if !strings.Contains(err.Error(), manifestPath) {
				t.Errorf("error %q does not name the manifest", err)
			}
			var syntaxErr *jsonpos.SyntaxError
			if tt.wantOffset >= 0 && (!errors.As(err, &syntaxErr) || syntaxErr.Offset != tt.wantOffset) {
				t.Errorf("error = %v, want a syntax error at offset %d", err, tt.wantOffset)
			}
		})
	}
}

func TestSupports(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{path: "/project/composer.json", want: true},
		{path: "/project/packages/billing/composer.json", want: true},
		{path: "composer.json", want: true},
		{path: "/project/vendor-bin/phpstan/composer.json", want: true},
		{path: "/project/vendor/symfony/console/composer.json", want: false},
		{path: "/project/vendor/composer/composer.json", want: false},
		{path: "/vendor/composer.json", want: false},
		{path: "/project/Composer.json", want: false},
		{path: "/project/composer.lock", want: false},
		{path: "/project/composer.json.bak", want: false},
		{path: "/project/package.json", want: false},
		{path: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got := (composer.ManifestParser{}).Supports(tt.path); got != tt.want {
				t.Errorf("Supports(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func readFixture(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return string(data)
}
