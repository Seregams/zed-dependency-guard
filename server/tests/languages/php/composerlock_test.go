package php_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/languages/php"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/golden"
)

func TestParseComposerLockGolden(t *testing.T) {
	source := domain.Source{Path: "/project/composer.lock", Text: readFixture(t, composerLockFixture)}

	installed, err := php.ParseComposerLock(t.Context(), source)
	if err != nil {
		t.Fatalf("ParseComposerLock error = %v", err)
	}

	golden.AssertInstalled(t, composerLockGolden, installed)
}

func TestParseComposerLockEdgeCases(t *testing.T) {
	tests := []struct {
		name string
		text string
		want []domain.PackageVersion
	}{
		{name: "no packages", text: `{"content-hash": "abc"}`, want: []domain.PackageVersion{}},
		{name: "empty sections", text: `{"packages": [], "packages-dev": []}`, want: []domain.PackageVersion{}},
		{
			name: "release with and without a v, which is dropped, and a dev package",
			text: `{"packages": [{"name": "symfony/console", "version": "v6.4.1"}, {"name": "psr/log", "version": "3.0.2"}],
				"packages-dev": [{"name": "mockery/mockery", "version": "1.6.15"}]}`,
			want: []domain.PackageVersion{
				composerVersion("mockery/mockery", "1.6.15"), composerVersion("psr/log", "3.0.2"), composerVersion("symfony/console", "6.4.1"),
			},
		},
		{
			name: "branches",
			text: `{"packages": [{"name": "a/main", "version": "dev-main"}, {"name": "a/alias", "version": "2.x-dev"},
				{"name": "a/minor", "version": "1.0.x-dev"}, {"name": "a/dev", "version": "1.0.0-DEV"}, {"name": "a/rc", "version": "1.0.0-RC1"}]}`,
			want: []domain.PackageVersion{composerVersion("a/rc", "1.0.0-RC1")},
		},
		{
			name: "path repository",
			text: `{"packages": [{"name": "acme/local", "version": "1.0.0", "dist": {"type": "path", "url": "packages/local"}},
				{"name": "acme/zip", "version": "1.0.0", "dist": {"type": "zip"}}]}`,
			want: []domain.PackageVersion{composerVersion("acme/zip", "1.0.0")},
		},
		{
			name: "name in capitals, no dist",
			text: `{"packages": [{"name": "Acme/Lib", "version": "2.0.0", "dist": null}]}`,
			want: []domain.PackageVersion{composerVersion("acme/lib", "2.0.0")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			installed, err := php.ParseComposerLock(t.Context(), domain.Source{Path: "/project/composer.lock", Text: tt.text})
			if err != nil {
				t.Fatalf("Parse error = %v", err)
			}
			if !slices.Equal(installed.All, tt.want) || len(installed.TopLevel) != 0 {
				t.Errorf("Parse = %+v, want All %+v and no TopLevel", installed, tt.want)
			}
		})
	}
}

func TestParseComposerLockRejectsMalformed(t *testing.T) {
	tests := []struct {
		name string
		text string
	}{
		{name: "null", text: `null`},
		{name: "not JSON", text: `packages: []`},
		{name: "packages as an object", text: `{"packages": {"psr/log": "3.0.2"}}`},
		{name: "version as a number", text: `{"packages": [{"name": "psr/log", "version": 3}]}`},
		{name: "package without a name", text: `{"packages": [{"version": "3.0.2"}]}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			installed, err := php.ParseComposerLock(t.Context(), domain.Source{Path: "/project/composer.lock", Text: tt.text})

			if !errors.Is(err, domain.ErrParse) {
				t.Fatalf("Parse error = %v, want ErrParse", err)
			}
			if len(installed.All) != 0 {
				t.Errorf("Parse = %+v, want no packages", installed)
			}
		})
	}
}
