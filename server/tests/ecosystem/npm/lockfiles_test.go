package npm_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/npm"
	"github.com/Seregams/zed-dependency-guard/server/internal/lockfile"
)

var _ domain.LockfileResolver = (*npm.LockfileResolver)(nil)

func TestResolveChoosesLockfile(t *testing.T) {
	tests := []struct {
		name           string
		files          []string
		packageManager string
		wantStatus     domain.LockfileStatus
		wantLockfiles  []string
	}{
		{name: "no lock-file", wantStatus: domain.LockfileStatusMissing, wantLockfiles: []string{}},
		{name: "package-lock", files: []string{"package-lock.json"}, wantStatus: domain.LockfileStatusFound, wantLockfiles: []string{"package-lock.json"}},
		{name: "bun.lock", files: []string{"bun.lock"}, wantStatus: domain.LockfileStatusFound, wantLockfiles: []string{"bun.lock"}},
		{name: "pnpm-lock", files: []string{"pnpm-lock.yaml"}, wantStatus: domain.LockfileStatusFound, wantLockfiles: []string{"pnpm-lock.yaml"}},
		{name: "yarn.lock", files: []string{"yarn.lock"}, wantStatus: domain.LockfileStatusFound, wantLockfiles: []string{"yarn.lock"}},
		{
			name:          "shrinkwrap before package-lock",
			files:         []string{"package-lock.json", "npm-shrinkwrap.json"},
			wantStatus:    domain.LockfileStatusFound,
			wantLockfiles: []string{"npm-shrinkwrap.json"},
		},
		{
			name:          "bun.lock before bun.lockb",
			files:         []string{"bun.lockb", "bun.lock"},
			wantStatus:    domain.LockfileStatusFound,
			wantLockfiles: []string{"bun.lock"},
		},
		{
			name:          "two package managers",
			files:         []string{"bun.lock", "package-lock.json"},
			wantStatus:    domain.LockfileStatusAmbiguous,
			wantLockfiles: []string{"package-lock.json", "bun.lock"},
		},
		{
			name:          "a lock-file we cannot read next to one we can",
			files:         []string{"package-lock.json", "bun.lockb"},
			wantStatus:    domain.LockfileStatusAmbiguous,
			wantLockfiles: []string{"package-lock.json", "bun.lockb"},
		},
		{
			name:          "pnpm and yarn",
			files:         []string{"yarn.lock", "pnpm-lock.yaml"},
			wantStatus:    domain.LockfileStatusAmbiguous,
			wantLockfiles: []string{"pnpm-lock.yaml", "yarn.lock"},
		},
		{
			name:           "packageManager chooses bun",
			files:          []string{"bun.lock", "package-lock.json"},
			packageManager: "bun@1.4.4",
			wantStatus:     domain.LockfileStatusFound,
			wantLockfiles:  []string{"bun.lock"},
		},
		{
			name:           "packageManager with a hash chooses npm",
			files:          []string{"bun.lock", "package-lock.json"},
			packageManager: "npm@12.1.0+sha512.abc123",
			wantStatus:     domain.LockfileStatusFound,
			wantLockfiles:  []string{"package-lock.json"},
		},
		{
			name:           "packageManager chooses pnpm",
			files:          []string{"yarn.lock", "pnpm-lock.yaml"},
			packageManager: "pnpm@12.16.1",
			wantStatus:     domain.LockfileStatusFound,
			wantLockfiles:  []string{"pnpm-lock.yaml"},
		},
		{
			name:           "packageManager chooses yarn",
			files:          []string{"yarn.lock", "package-lock.json"},
			packageManager: "yarn@4.18.1",
			wantStatus:     domain.LockfileStatusFound,
			wantLockfiles:  []string{"yarn.lock"},
		},
		{
			name:           "packageManager without its lock-file",
			files:          []string{"bun.lock"},
			packageManager: "npm@12.1.0",
			wantStatus:     domain.LockfileStatusMissing,
			wantLockfiles:  []string{},
		},
		{
			name:           "packageManager names an unknown tool",
			files:          []string{"package-lock.json"},
			packageManager: "deno@2.0.0",
			wantStatus:     domain.LockfileStatusMissing,
			wantLockfiles:  []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range tt.files {
				writeLockfile(t, dir, name)
			}
			manifest := domain.Manifest{Path: filepath.Join(dir, "package.json"), PackageManager: tt.packageManager}

			got, err := newResolver().Resolve(t.Context(), manifest)
			if err != nil {
				t.Fatalf("Resolve error = %v", err)
			}

			wantLockfiles := []string{}
			for _, name := range tt.wantLockfiles {
				wantLockfiles = append(wantLockfiles, filepath.Join(dir, name))
			}
			if got.Status != tt.wantStatus || !slices.Equal(got.Lockfiles, wantLockfiles) {
				t.Errorf("Resolve = %s %v, want %s %v", got.Status, got.Lockfiles, tt.wantStatus, wantLockfiles)
			}
			if got.Installed.All == nil || got.Installed.TopLevel == nil {
				t.Errorf("Installed = %+v, want empty slices instead of nil", got.Installed)
			}
			if got.Status != domain.LockfileStatusFound && (len(got.Installed.All) != 0 || len(got.Installed.TopLevel) != 0) {
				t.Errorf("Installed = %+v without a chosen lock-file, want nothing", got.Installed)
			}
		})
	}
}

func TestResolveReadsChosenLockfile(t *testing.T) {
	tests := []struct {
		lockfile     string
		wantTopLevel int
	}{
		{lockfile: "package-lock.json", wantTopLevel: 10},
		{lockfile: "bun.lock", wantTopLevel: 0},
		{lockfile: "pnpm-lock.yaml", wantTopLevel: 0},
		{lockfile: "yarn.lock", wantTopLevel: 0},
	}

	for _, tt := range tests {
		t.Run(tt.lockfile, func(t *testing.T) {
			dir := t.TempDir()
			writeLockfile(t, dir, tt.lockfile)

			got, err := newResolver().Resolve(t.Context(), domain.Manifest{Path: filepath.Join(dir, "package.json")})
			if err != nil {
				t.Fatalf("Resolve error = %v", err)
			}

			if len(got.Installed.All) != 13 || len(got.Installed.TopLevel) != tt.wantTopLevel {
				t.Errorf("Installed = %d packages, %d at the top; want the 13 packages of the fixture, %d at the top",
					len(got.Installed.All), len(got.Installed.TopLevel), tt.wantTopLevel)
			}
		})
	}
}

func TestResolveFailsOnUnreadableLockfile(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		content string
		want    error
	}{
		{name: "malformed package-lock", file: "package-lock.json", content: `{"packages": [`, want: domain.ErrParse},
		{name: "malformed pnpm-lock", file: "pnpm-lock.yaml", content: "packages: [\n", want: domain.ErrParse},
		{name: "malformed yarn.lock", file: "yarn.lock", content: "  version \"2.1.3\"\n", want: domain.ErrParse},
		{name: "binary bun lock-file", file: "bun.lockb", content: "#!/usr/bin/env bun\n", want: errors.ErrUnsupported},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tt.file), []byte(tt.content), 0o644); err != nil {
				t.Fatalf("write lock-file: %v", err)
			}

			_, err := newResolver().Resolve(t.Context(), domain.Manifest{Path: filepath.Join(dir, "package.json")})

			if !errors.Is(err, tt.want) {
				t.Errorf("Resolve error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestResolveIgnoresDirectoriesNamedLikeLockfiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "package-lock.json"), 0o755); err != nil {
		t.Fatalf("create directory: %v", err)
	}

	got, err := newResolver().Resolve(t.Context(), domain.Manifest{Path: filepath.Join(dir, "package.json")})

	if err != nil || got.Status != domain.LockfileStatusMissing {
		t.Errorf("Resolve = %s, %v; want missing", got.Status, err)
	}
}

func TestLockfileNames(t *testing.T) {
	want := []string{"npm-shrinkwrap.json", "package-lock.json", "bun.lock", "bun.lockb", "pnpm-lock.yaml", "yarn.lock"}
	if got := newResolver().LockfileNames(); !slices.Equal(got, want) {
		t.Errorf("LockfileNames = %v, want %v", got, want)
	}
}

func TestParseReadsPackageManager(t *testing.T) {
	tests := []struct {
		name string
		text string
		want string
	}{
		{name: "declared", text: `{"packageManager": "pnpm@9.1.0+sha512.abc"}`, want: "pnpm@9.1.0+sha512.abc"},
		{name: "absent", text: `{"dependencies": {}}`, want: ""},
		{name: "not a string", text: `{"packageManager": {"name": "npm"}}`, want: ""},
		{name: "declared twice", text: `{"packageManager": "npm@10.0.0", "packageManager": "bun@1.4.4"}`, want: "bun@1.4.4"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manifest, err := npm.ManifestParser{}.Parse(t.Context(), domain.ManifestSource{Path: manifestPath, Text: tt.text})
			if err != nil {
				t.Fatalf("Parse error = %v", err)
			}
			if manifest.PackageManager != tt.want {
				t.Errorf("PackageManager = %q, want %q", manifest.PackageManager, tt.want)
			}
		})
	}
}

func newResolver() *npm.LockfileResolver {
	reader := lockfile.NewReader(lockfile.NewParser(npm.Ecosystem), cache.New[domain.InstalledPackages](cache.DefaultConfig()))
	return npm.NewLockfileResolver(reader)
}

func writeLockfile(t *testing.T, dir, name string) string {
	t.Helper()
	fixtures := map[string]string{
		"package-lock.json":   "npm-v3.package-lock.json",
		"npm-shrinkwrap.json": "npm-v3.package-lock.json",
		"bun.lock":            "bun-v2.bun.lock",
		"pnpm-lock.yaml":      "pnpm-v9.pnpm-lock.yaml",
		"yarn.lock":           "yarn-v1.yarn.lock",
	}
	content := []byte("unreadable\n")
	if fixture, ok := fixtures[name]; ok {
		content = []byte(readFixture(t, filepath.Join(lockfileFixtures, fixture)))
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}
