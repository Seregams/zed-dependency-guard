package javascript_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/languages/javascript"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/jsonpos"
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

			manifest, err := javascript.ManifestParser{}.Parse(t.Context(), domain.Source{Path: manifestPath, Text: text})
			if err != nil {
				t.Fatalf("Parse error = %v", err)
			}

			golden.AssertJSON(t, filepath.Join(manifestFixtures, name+goldenSuffix), manifestview.JSON(t, text, manifest))
		})
	}
}

func TestParseRejectsInvalidManifest(t *testing.T) {
	tests := []struct {
		name       string
		text       string
		wantOffset int
	}{
		{name: "missing comma", text: readFixture(t, filepath.Join(manifestFixtures, "invalid", "missing-comma"+manifestSuffix)), wantOffset: 66},
		{name: "empty file", text: "", wantOffset: 0},
		{name: "array instead of object", text: `[]`, wantOffset: -1},
		{name: "string instead of object", text: `"react"`, wantOffset: -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := javascript.ManifestParser{}.Parse(t.Context(), domain.Source{Path: manifestPath, Text: tt.text})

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
		{path: "/project/package.json", want: true},
		{path: "/project/packages/app/package.json", want: true},
		{path: "package.json", want: true},
		{path: "/project/node_modules_backup/package.json", want: true},
		{path: "/project/node_modules/react/package.json", want: false},
		{path: "/project/node_modules/@scope/pkg/package.json", want: false},
		{path: "/node_modules/package.json", want: false},
		{path: "/project/Package.json", want: false},
		{path: "/project/package.json.bak", want: false},
		{path: "/project/composer.json", want: false},
		{path: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got := (javascript.ManifestParser{}).Supports(tt.path); got != tt.want {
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
