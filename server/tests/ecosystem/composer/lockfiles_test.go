package composer_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/composer"
	"github.com/Seregams/zed-dependency-guard/server/internal/lockfile"
)

var _ domain.LockfileResolver = (*composer.LockfileResolver)(nil)

func TestResolveReadsComposerLock(t *testing.T) {
	dir := t.TempDir()
	path := writeComposerLock(t, dir, readFixture(t, composerLockFixture))

	got, err := newResolver().Resolve(t.Context(), domain.Manifest{Path: filepath.Join(dir, "composer.json")})
	if err != nil {
		t.Fatalf("Resolve error = %v", err)
	}

	if got.Status != domain.LockfileStatusFound || !slices.Equal(got.Lockfiles, []string{path}) {
		t.Errorf("Resolve = %s %v, want found %s", got.Status, got.Lockfiles, path)
	}
	for _, want := range []domain.PackageVersion{
		composerVersion("symfony/console", "6.4.1"),
		composerVersion("hamcrest/hamcrest-php", "3.0.0"),
		composerVersion("monolog/monolog", "3.12.1"),
		composerVersion("guzzlehttp/psr7", "1.8.0"),
	} {
		if !slices.Contains(got.Installed.All, want) {
			t.Errorf("installed packages %v lack %v", got.Installed.All, want)
		}
	}
	if len(got.Installed.All) != 15 || len(got.Installed.TopLevel) != 0 {
		t.Errorf("installed %d packages, %d top-level; want 15 and none", len(got.Installed.All), len(got.Installed.TopLevel))
	}
}

func TestResolveWithoutComposerLock(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{name: "no lock-file", setup: func(*testing.T, string) {}},
		{name: "directory named composer.lock", setup: func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, "composer.lock"), 0o755); err != nil {
				t.Fatalf("create directory: %v", err)
			}
		}},
		{name: "lock-file of npm only", setup: func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{}`), 0o644); err != nil {
				t.Fatalf("write lock-file: %v", err)
			}
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(t, dir)

			got, err := newResolver().Resolve(t.Context(), domain.Manifest{Path: filepath.Join(dir, "composer.json")})

			if err != nil || got.Status != domain.LockfileStatusMissing || len(got.Lockfiles) != 0 || len(got.Installed.All) != 0 {
				t.Errorf("Resolve = %+v, %v; want missing with nothing installed", got, err)
			}
		})
	}
}

func TestResolveFailsOnMalformedComposerLock(t *testing.T) {
	dir := t.TempDir()
	writeComposerLock(t, dir, `{"packages": [`)

	_, err := newResolver().Resolve(t.Context(), domain.Manifest{Path: filepath.Join(dir, "composer.json")})

	if !errors.Is(err, domain.ErrParse) {
		t.Errorf("Resolve error = %v, want ErrParse", err)
	}
}

func TestComposerLockfileNames(t *testing.T) {
	if got := newResolver().LockfileNames(); !slices.Equal(got, []string{"composer.lock"}) {
		t.Errorf("LockfileNames = %v, want [composer.lock]", got)
	}
}

func newResolver() *composer.LockfileResolver {
	reader := lockfile.NewReader(lockfile.NewParser(composer.Ecosystem), cache.New[domain.InstalledPackages](cache.DefaultConfig()))
	return composer.NewLockfileResolver(reader)
}

func writeComposerLock(t *testing.T, dir, text string) string {
	t.Helper()
	path := filepath.Join(dir, "composer.lock")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatalf("write composer.lock: %v", err)
	}
	return path
}

func composerVersion(name, version string) domain.PackageVersion {
	return domain.PackageVersion{Package: composerPackage(name), Version: version}
}
