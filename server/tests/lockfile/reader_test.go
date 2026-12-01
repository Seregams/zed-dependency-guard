package lockfile_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/npm"
	"github.com/Seregams/zed-dependency-guard/server/internal/lockfile"
)

func TestReadParsesUnchangedLockfileOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-lock.json")
	writeFile(t, path, readFixture(t, "npm-v3.package-lock.json"))
	parser := &countingParser{parser: lockfile.NewParser(npm.Ecosystem)}
	reader := newReader(parser)

	for range 3 {
		if _, err := reader.Read(t.Context(), path, stat(t, path)); err != nil {
			t.Fatalf("Read error = %v", err)
		}
	}
	if got := parser.count(); got != 1 {
		t.Errorf("unchanged lock-file parsed %d times, want once", got)
	}
}

func TestReadParsesChangedLockfileAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-lock.json")
	writeFile(t, path, readFixture(t, "npm-v3.package-lock.json"))
	parser := &countingParser{parser: lockfile.NewParser(npm.Ecosystem)}
	reader := newReader(parser)
	if _, err := reader.Read(t.Context(), path, stat(t, path)); err != nil {
		t.Fatalf("Read error = %v", err)
	}

	writeFile(t, path, `{"lockfileVersion": 3, "packages": {"node_modules/ms": {"version": "2.1.3"}}}`)
	got, err := reader.Read(t.Context(), path, stat(t, path))
	if err != nil {
		t.Fatalf("Read error = %v", err)
	}

	want := []domain.PackageVersion{npmPackage("ms", "2.1.3")}
	if parser.count() != 2 || !slices.Equal(got.All, want) {
		t.Errorf("after a rewrite: %d parses, installed %v; want 2 parses and %v", parser.count(), got.All, want)
	}
}

func TestReadFailsOnLockfileRemovedAfterStat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-lock.json")
	writeFile(t, path, `{"lockfileVersion": 3, "packages": {}}`)
	info := stat(t, path)
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove lock-file: %v", err)
	}

	_, err := newReader(lockfile.NewParser(npm.Ecosystem)).Read(t.Context(), path, info)

	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Read error = %v, want ErrNotExist", err)
	}
}

func TestReadFailsOnMalformedLockfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package-lock.json")
	writeFile(t, path, `{"packages": `)

	_, err := newReader(lockfile.NewParser(npm.Ecosystem)).Read(t.Context(), path, stat(t, path))

	if !errors.Is(err, domain.ErrParse) {
		t.Errorf("Read error = %v, want ErrParse", err)
	}
}

func newReader(parser domain.LockfileParser) *lockfile.Reader {
	return lockfile.NewReader(parser, cache.New[domain.InstalledPackages](cache.DefaultConfig()))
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

func (p *countingParser) Parse(ctx context.Context, source domain.LockfileSource) (domain.InstalledPackages, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	return p.parser.Parse(ctx, source)
}

func (p *countingParser) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}
