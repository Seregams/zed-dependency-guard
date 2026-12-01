package lockfile_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/lockfile"
)

func TestReadParsesUnchangedLockfileOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-lock.json")
	writeFile(t, path, "ms")
	parse := &countingParse{}
	reader := lockfile.NewReader(parse.packageNamedByText)

	for range 3 {
		if _, err := reader.Read(t.Context(), path, stat(t, path)); err != nil {
			t.Fatalf("Read error = %v", err)
		}
	}
	if got := parse.count(); got != 1 {
		t.Errorf("unchanged lock-file parsed %d times, want once", got)
	}
}

func TestReadParsesChangedLockfileAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-lock.json")
	writeFile(t, path, "ms")
	parse := &countingParse{}
	reader := lockfile.NewReader(parse.packageNamedByText)
	if _, err := reader.Read(t.Context(), path, stat(t, path)); err != nil {
		t.Fatalf("Read error = %v", err)
	}

	writeFile(t, path, "chalk")
	got, err := reader.Read(t.Context(), path, stat(t, path))
	if err != nil {
		t.Fatalf("Read error = %v", err)
	}

	want := []domain.PackageVersion{{Package: domain.Package{Name: "chalk"}}}
	if parse.count() != 2 || !slices.Equal(got.All, want) {
		t.Errorf("after a rewrite: %d parses, installed %v; want 2 parses and %v", parse.count(), got.All, want)
	}
}

func TestReadFailsOnLockfileRemovedAfterStat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-lock.json")
	writeFile(t, path, "ms")
	info := stat(t, path)
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove lock-file: %v", err)
	}

	_, err := lockfile.NewReader((&countingParse{}).packageNamedByText).Read(t.Context(), path, info)

	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Read error = %v, want ErrNotExist", err)
	}
}

func TestReadPassesParseErrorOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-lock.json")
	writeFile(t, path, "{")
	failing := func(context.Context, domain.Source) (domain.InstalledPackages, error) {
		return domain.InstalledPackages{}, domain.ErrParse
	}

	_, err := lockfile.NewReader(failing).Read(t.Context(), path, stat(t, path))

	if !errors.Is(err, domain.ErrParse) {
		t.Errorf("Read error = %v, want ErrParse", err)
	}
}

func TestInstalledPackagesSortsAndKeepsEachVersionOnce(t *testing.T) {
	installed := lockfile.InstalledPackages("npm", []lockfile.Install{
		{Name: "ms", Version: "2.1.3", TopLevelName: "ms"},
		{Name: "chalk", Version: "2.4.2", TopLevelName: "chalk-legacy"},
		{Name: "ms", Version: "2.1.3"},
		{Name: "chalk", Version: "5.3.0"},
	})

	chalkLegacy := domain.PackageVersion{Package: domain.Package{Ecosystem: "npm", Name: "chalk"}, Version: "2.4.2"}
	chalk := domain.PackageVersion{Package: domain.Package{Ecosystem: "npm", Name: "chalk"}, Version: "5.3.0"}
	ms := domain.PackageVersion{Package: domain.Package{Ecosystem: "npm", Name: "ms"}, Version: "2.1.3"}
	if want := []domain.PackageVersion{chalkLegacy, chalk, ms}; !slices.Equal(installed.All, want) {
		t.Errorf("All = %v, want %v", installed.All, want)
	}
	wantTopLevel := []domain.InstalledVersion{
		{DependencyName: "chalk-legacy", PackageVersion: chalkLegacy},
		{DependencyName: "ms", PackageVersion: ms},
	}
	if !slices.Equal(installed.TopLevel, wantTopLevel) {
		t.Errorf("TopLevel = %v, want %v", installed.TopLevel, wantTopLevel)
	}
}

func TestInstalledPackagesOfNothingAreEmptyLists(t *testing.T) {
	installed := lockfile.InstalledPackages("npm", []lockfile.Install{})

	if installed.All == nil || installed.TopLevel == nil || len(installed.All) != 0 || len(installed.TopLevel) != 0 {
		t.Errorf("InstalledPackages = %+v, want empty lists", installed)
	}
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func stat(t *testing.T, path string) fs.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info
}

func (p *countingParse) packageNamedByText(_ context.Context, source domain.Source) (domain.InstalledPackages, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	return domain.InstalledPackages{All: []domain.PackageVersion{{Package: domain.Package{Name: source.Text}}}}, nil
}

func (p *countingParse) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}
