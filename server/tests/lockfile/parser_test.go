package lockfile_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/composer"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/npm"
	"github.com/Seregams/zed-dependency-guard/server/internal/lockfile"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/golden"
)

var _ domain.LockfileParser = lockfile.NewParser(npm.Ecosystem)

func TestParseGolden(t *testing.T) {
	tests := []struct {
		name      string
		fixture   string
		lockfile  string
		ecosystem domain.Ecosystem
		golden    string
	}{
		{name: "package-lock v1", fixture: "npm-v1.package-lock.json", lockfile: "package-lock.json", ecosystem: npm.Ecosystem, golden: "npm-v1.golden.json"},
		{name: "package-lock v2", fixture: "npm-v2.package-lock.json", lockfile: "package-lock.json", ecosystem: npm.Ecosystem, golden: "npm-v2.golden.json"},
		{name: "package-lock v3", fixture: "npm-v3.package-lock.json", lockfile: "package-lock.json", ecosystem: npm.Ecosystem, golden: "npm-v3.golden.json"},
		{name: "npm-shrinkwrap", fixture: "npm-v3.package-lock.json", lockfile: "npm-shrinkwrap.json", ecosystem: npm.Ecosystem, golden: "npm-v3.golden.json"},
		{name: "bun.lock", fixture: "bun-v2.bun.lock", lockfile: "bun.lock", ecosystem: npm.Ecosystem, golden: "bun-v2.golden.json"},
		{name: "pnpm-lock v6", fixture: "pnpm-v6.pnpm-lock.yaml", lockfile: "pnpm-lock.yaml", ecosystem: npm.Ecosystem, golden: "pnpm-v6.golden.json"},
		{name: "pnpm-lock v9", fixture: "pnpm-v9.pnpm-lock.yaml", lockfile: "pnpm-lock.yaml", ecosystem: npm.Ecosystem, golden: "pnpm-v9.golden.json"},
		{
			name:      "pnpm-lock v9 with a document for the package manager",
			fixture:   "pnpm-v9-package-manager.pnpm-lock.yaml",
			lockfile:  "pnpm-lock.yaml",
			ecosystem: npm.Ecosystem,
			golden:    "pnpm-v9-package-manager.golden.json",
		},
		{name: "yarn classic", fixture: "yarn-v1.yarn.lock", lockfile: "yarn.lock", ecosystem: npm.Ecosystem, golden: "yarn-v1.golden.json"},
		{name: "yarn berry v6", fixture: "yarn-v6.yarn.lock", lockfile: "yarn.lock", ecosystem: npm.Ecosystem, golden: "yarn-v6.golden.json"},
		{name: "yarn berry v10", fixture: "yarn-v10.yarn.lock", lockfile: "yarn.lock", ecosystem: npm.Ecosystem, golden: "yarn-v10.golden.json"},
		{name: "composer.lock", fixture: "composer.composer.lock", lockfile: "composer.lock", ecosystem: composer.Ecosystem, golden: "composer.golden.json"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := domain.LockfileSource{Path: filepath.Join(projectDir, tt.lockfile), Text: readFixture(t, tt.fixture)}

			installed, err := lockfile.NewParser(tt.ecosystem).Parse(t.Context(), source)
			if err != nil {
				t.Fatalf("Parse error = %v", err)
			}

			golden.AssertJSON(t, filepath.Join(lockfileFixtures, tt.golden), goldenJSON(t, installed))
		})
	}
}

func TestParseEdgeCases(t *testing.T) {
	ms := npmPackage("ms", "2.1.3")

	tests := []struct {
		name         string
		path         string
		text         string
		wantAll      []domain.PackageVersion
		wantTopLevel []domain.InstalledVersion
	}{
		{
			name:         "package-lock without packages",
			path:         "/project/package-lock.json",
			text:         `{"name": "app", "lockfileVersion": 3}`,
			wantAll:      []domain.PackageVersion{},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name:         "package-lock with the root package only",
			path:         "/project/package-lock.json",
			text:         `{"lockfileVersion": 3, "packages": {"": {"name": "app", "version": "1.0.0"}}}`,
			wantAll:      []domain.PackageVersion{},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name:         "bun.lock without packages",
			path:         "/project/bun.lock",
			text:         `{"lockfileVersion": 1, "workspaces": {"": {"name": "app"}},}`,
			wantAll:      []domain.PackageVersion{},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name:         "bun.lock with the same version installed twice",
			path:         "/project/bun.lock",
			text:         `{"packages": {"ms": ["ms@2.1.3", "", {}, "sha512-a"], "debug/ms": ["ms@2.1.3", "", {}, "sha512-a"]}}`,
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name: "bun.lock protocols instead of versions",
			path: "/project/bun.lock",
			text: `{"packages": {
				"linked": ["linked@link:linked"],
				"member": ["member@workspace:packages/member"],
				"local": ["local@file:vendor/local", {}],
				"remote": ["remote@https://example.com/remote.tgz", {}],
				"forked": ["forked@github:user/forked#abc1234", {}, "user-forked-abc1234"],
				"ms": ["ms@2.1.3", "", {}, "sha512-a"]
			}}`,
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name:         "empty pnpm-lock",
			path:         "/project/pnpm-lock.yaml",
			text:         "",
			wantAll:      []domain.PackageVersion{},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name: "pnpm-lock local packages",
			path: "/project/pnpm-lock.yaml",
			text: `lockfileVersion: '9.0'
packages:
  local@file:vendor/local:
    resolution: {directory: vendor/local, type: directory}
  ms@2.1.3:
    resolution: {integrity: sha512-a}
`,
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name: "pnpm-lock v6 local package with a name only",
			path: "/project/pnpm-lock.yaml",
			text: `lockfileVersion: '6.0'
packages:
  file:vendor/local:
    resolution: {directory: vendor/local, type: directory}
    name: local
  /ms@2.1.3:
    resolution: {integrity: sha512-a}
`,
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name:         "pnpm-lock with a document for the package manager only",
			path:         "/project/pnpm-lock.yaml",
			text:         "---\nlockfileVersion: '9.0'\npackages:\n  pnpm@12.16.1:\n    hasBin: true\n---\nlockfileVersion: '9.0'\nimporters:\n  .: {}\n",
			wantAll:      []domain.PackageVersion{},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name:         "pnpm-lock documents with Windows line endings",
			path:         "/project/pnpm-lock.yaml",
			text:         "---\r\nlockfileVersion: '9.0'\r\npackages:\r\n  pnpm@12.16.1: {}\r\n---\r\nlockfileVersion: '9.0'\r\npackages:\r\n  ms@2.1.3: {}\r\n",
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name:         "empty yarn.lock",
			path:         "/project/yarn.lock",
			text:         "",
			wantAll:      []domain.PackageVersion{},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name: "yarn berry local packages",
			path: "/project/yarn.lock",
			text: `__metadata:
  version: 10

"member@workspace:packages/member":
  version: 0.0.0-use.local
  resolution: "member@workspace:packages/member"

"linked@link:../linked::locator=app%40workspace%3A.":
  version: 0.0.0-use.local
  resolution: "linked@link:../linked::locator=app%40workspace%3A."

"ms@npm:^2.1.3":
  version: 2.1.3
  resolution: "ms@npm:2.1.3"
`,
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name: "yarn classic entry without a version",
			path: "/project/yarn.lock",
			text: `broken@^1.0.0:
  resolved "https://registry.yarnpkg.com/broken/-/broken-1.0.0.tgz"

ms@^2.1.3, ms@^2.1.1:
  version "2.1.3"
`,
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name: "package-lock git dependency with the version of its package.json",
			path: "/project/package-lock.json",
			text: `{"lockfileVersion": 3, "packages": {
				"node_modules/forked": {"version": "7.0.0", "resolved": "git+ssh://git@github.com/user/forked.git#98e8ff1da1a89f93d1397a24d7413ed15421c139"},
				"node_modules/ms": {"version": "2.1.3", "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"}
			}}`,
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{topLevel("ms", ms)},
		},
		{
			name: "package-lock local packages",
			path: "/project/package-lock.json",
			text: `{"lockfileVersion": 3, "packages": {
				"node_modules/member": {"resolved": "packages/member", "link": true},
				"packages/member": {"name": "member", "version": "0.1.0"},
				"node_modules/tarball": {"version": "1.0.0", "resolved": "file:vendor/tarball-1.0.0.tgz"},
				"node_modules_backup/old": {"version": "1.0.0"}
			}}`,
			wantAll:      []domain.PackageVersion{},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name:         "package-lock without resolved URLs",
			path:         "/project/package-lock.json",
			text:         `{"lockfileVersion": 3, "packages": {"node_modules/ms": {"version": "2.1.3"}}}`,
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{topLevel("ms", ms)},
		},
		{
			name: "package-lock nested installs",
			path: "/project/package-lock.json",
			text: `{"lockfileVersion": 3, "packages": {
				"packages/app/node_modules/ms": {"version": "2.1.3"},
				"node_modules/a/node_modules/@scope/b": {"version": "1.0.0"}
			}}`,
			wantAll:      []domain.PackageVersion{npmPackage("@scope/b", "1.0.0"), ms},
			wantTopLevel: []domain.InstalledVersion{},
		},
		{
			name:         "package-lock alias",
			path:         "/project/package-lock.json",
			text:         `{"lockfileVersion": 3, "packages": {"node_modules/ms-old": {"name": "ms", "version": "2.1.3"}}}`,
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{topLevel("ms-old", ms)},
		},
		{
			name: "package-lock v1 alias without a version",
			path: "/project/package-lock.json",
			text: `{"lockfileVersion": 1, "dependencies": {
				"broken": {"version": "npm:ms"},
				"ms": {"version": "2.1.3"}
			}}`,
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{topLevel("ms", ms)},
		},
		{
			name:         "lock-file in a subdirectory",
			path:         "/project/apps/web/package-lock.json",
			text:         `{"lockfileVersion": 3, "packages": {"node_modules/ms": {"version": "2.1.3"}}}`,
			wantAll:      []domain.PackageVersion{ms},
			wantTopLevel: []domain.InstalledVersion{topLevel("ms", ms)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			installed, err := lockfile.NewParser(npm.Ecosystem).Parse(t.Context(), domain.LockfileSource{Path: tt.path, Text: tt.text})
			if err != nil {
				t.Fatalf("Parse error = %v", err)
			}

			if installed.All == nil || installed.TopLevel == nil {
				t.Fatalf("Parse = %+v, want empty slices instead of nil", installed)
			}
			if !slices.Equal(installed.All, tt.wantAll) {
				t.Errorf("All = %v, want %v", installed.All, tt.wantAll)
			}
			if !slices.Equal(installed.TopLevel, tt.wantTopLevel) {
				t.Errorf("TopLevel = %v, want %v", installed.TopLevel, tt.wantTopLevel)
			}
		})
	}
}

func TestParseRejectsMalformedLockfile(t *testing.T) {
	packageLock := readFixture(t, "npm-v3.package-lock.json")
	bunLock := readFixture(t, "bun-v2.bun.lock")

	tests := []struct {
		name string
		path string
		text string
	}{
		{name: "truncated package-lock", path: "/project/package-lock.json", text: packageLock[:len(packageLock)/2]},
		{name: "truncated bun.lock", path: "/project/bun.lock", text: bunLock[:len(bunLock)/2]},
		{name: "empty package-lock", path: "/project/package-lock.json", text: ""},
		{name: "empty bun.lock", path: "/project/bun.lock", text: ""},
		{name: "null package-lock", path: "/project/package-lock.json", text: "null"},
		{name: "null bun.lock", path: "/project/bun.lock", text: "null"},
		{name: "array instead of object", path: "/project/package-lock.json", text: "[]"},
		{name: "packages as an array", path: "/project/package-lock.json", text: `{"lockfileVersion": 3, "packages": []}`},
		{name: "package entry as a string", path: "/project/package-lock.json", text: `{"lockfileVersion": 3, "packages": {"node_modules/ms": "2.1.3"}}`},
		{name: "version as a number", path: "/project/package-lock.json", text: `{"lockfileVersion": 1, "dependencies": {"ms": {"version": 2}}}`},
		{name: "empty bun tuple", path: "/project/bun.lock", text: `{"packages": {"ms": []}}`},
		{name: "bun tuple without a name", path: "/project/bun.lock", text: `{"packages": {"ms": [123, "", {}, "sha512-a"]}}`},
		{name: "not JSON", path: "/project/bun.lock", text: "lockfile v1\nms@2.1.3"},
		{name: "pnpm-lock not YAML", path: "/project/pnpm-lock.yaml", text: "lockfileVersion: '9.0'\npackages: [\n"},
		{name: "pnpm-lock version not a number", path: "/project/pnpm-lock.yaml", text: "lockfileVersion: next\n"},
		{name: "pnpm-lock packages as a list", path: "/project/pnpm-lock.yaml", text: "lockfileVersion: '9.0'\npackages:\n  - ms@2.1.3\n"},
		{name: "pnpm-lock v6 package path without a slash", path: "/project/pnpm-lock.yaml", text: "lockfileVersion: '6.0'\npackages:\n  ms:\n    resolution: {integrity: sha512-a}\n"},
		{name: "broken document after the one for the package manager", path: "/project/pnpm-lock.yaml", text: "---\nlockfileVersion: '9.0'\n---\npackages: [\n"},
		{name: "yarn.lock starting with a property", path: "/project/yarn.lock", text: "  version \"2.1.3\"\nms@^2.1.3:\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			installed, err := lockfile.NewParser(npm.Ecosystem).Parse(t.Context(), domain.LockfileSource{Path: tt.path, Text: tt.text})

			if !errors.Is(err, domain.ErrParse) {
				t.Fatalf("Parse error = %v, want ErrParse", err)
			}
			if !strings.Contains(err.Error(), tt.path) {
				t.Errorf("error %q does not name the lock-file", err)
			}
			if len(installed.All) != 0 || len(installed.TopLevel) != 0 {
				t.Errorf("Parse = %+v, want no packages", installed)
			}
		})
	}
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
			name: "release with and without a v, and a dev package",
			text: `{"packages": [{"name": "symfony/console", "version": "v6.4.1"}, {"name": "psr/log", "version": "3.0.2"}],
				"packages-dev": [{"name": "mockery/mockery", "version": "1.6.15"}]}`,
			want: []domain.PackageVersion{
				composerPackage("mockery/mockery", "1.6.15"), composerPackage("psr/log", "3.0.2"), composerPackage("symfony/console", "v6.4.1"),
			},
		},
		{
			name: "branches",
			text: `{"packages": [{"name": "a/main", "version": "dev-main"}, {"name": "a/alias", "version": "2.x-dev"},
				{"name": "a/minor", "version": "1.0.x-dev"}, {"name": "a/dev", "version": "1.0.0-DEV"}, {"name": "a/rc", "version": "1.0.0-RC1"}]}`,
			want: []domain.PackageVersion{composerPackage("a/rc", "1.0.0-RC1")},
		},
		{
			name: "path repository",
			text: `{"packages": [{"name": "acme/local", "version": "1.0.0", "dist": {"type": "path", "url": "packages/local"}},
				{"name": "acme/zip", "version": "1.0.0", "dist": {"type": "zip"}}]}`,
			want: []domain.PackageVersion{composerPackage("acme/zip", "1.0.0")},
		},
		{
			name: "name in capitals, no dist",
			text: `{"packages": [{"name": "Acme/Lib", "version": "2.0.0", "dist": null}]}`,
			want: []domain.PackageVersion{composerPackage("acme/lib", "2.0.0")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			installed, err := lockfile.NewParser(composer.Ecosystem).Parse(t.Context(), domain.LockfileSource{Path: "/project/composer.lock", Text: tt.text})
			if err != nil {
				t.Fatalf("Parse error = %v", err)
			}
			if !slices.Equal(installed.All, tt.want) || len(installed.TopLevel) != 0 {
				t.Errorf("Parse = %+v, want All %+v and no TopLevel", installed, tt.want)
			}
		})
	}
}

func TestParseRejectsMalformedComposerLock(t *testing.T) {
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
			installed, err := lockfile.NewParser(composer.Ecosystem).Parse(t.Context(), domain.LockfileSource{Path: "/project/composer.lock", Text: tt.text})

			if !errors.Is(err, domain.ErrParse) {
				t.Fatalf("Parse error = %v, want ErrParse", err)
			}
			if len(installed.All) != 0 {
				t.Errorf("Parse = %+v, want no packages", installed)
			}
		})
	}
}

func TestParseRejectsUnknownLockfile(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{name: "binary bun lock-file", path: "/project/bun.lockb"},
		{name: "pnpm-lock with another extension", path: "/project/pnpm-lock.yml"},
		{name: "composer manifest", path: "/project/composer.json"},
		{name: "manifest", path: "/project/package.json"},
		{name: "other case", path: "/project/Package-Lock.json"},
		{name: "backup copy", path: "/project/package-lock.json.bak"},
		{name: "empty path", path: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := lockfile.NewParser(npm.Ecosystem).Parse(t.Context(), domain.LockfileSource{Path: tt.path, Text: "{}"})

			if !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("Parse error = %v, want ErrUnsupported", err)
			}
			if errors.Is(err, domain.ErrParse) {
				t.Errorf("error %v is classified as a parse error", err)
			}
		})
	}
}

func npmPackage(name, version string) domain.PackageVersion {
	return domain.PackageVersion{Package: domain.Package{Ecosystem: npm.Ecosystem, Name: name}, Version: version}
}

func composerPackage(name, version string) domain.PackageVersion {
	return domain.PackageVersion{Package: domain.Package{Ecosystem: composer.Ecosystem, Name: name}, Version: version}
}

func topLevel(dependency string, pv domain.PackageVersion) domain.InstalledVersion {
	return domain.InstalledVersion{DependencyName: dependency, PackageVersion: pv}
}

func readFixture(t *testing.T, name string) string {
	t.Helper()

	text, err := os.ReadFile(filepath.Join(lockfileFixtures, name))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return string(text)
}

func goldenJSON(t *testing.T, installed domain.InstalledPackages) []byte {
	t.Helper()

	out := goldenInstalled{All: []goldenPackage{}, TopLevel: []goldenTopLevel{}}
	for _, p := range installed.All {
		out.All = append(out.All, goldenPackage{Ecosystem: string(p.Package.Ecosystem), Name: p.Package.Name, Version: p.Version})
	}
	for _, p := range installed.TopLevel {
		out.TopLevel = append(out.TopLevel, goldenTopLevel{Dependency: p.DependencyName, Name: p.Package.Name, Version: p.Version})
	}
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal installed packages: %v", err)
	}
	return data
}
