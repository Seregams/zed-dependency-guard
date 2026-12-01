package analysis_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/semver"
)

const lockPath = "/project/package-lock.json"

func TestInstalledVersion(t *testing.T) {
	reactDep := constraint("react", "dependencies", "react", "^18.0.0")

	tests := []struct {
		name     string
		dep      domain.Dependency
		topLevel []domain.InstalledVersion
		all      []domain.PackageVersion
		want     string
	}{
		{
			name:     "top-level install above the manifest minimum",
			dep:      reactDep,
			topLevel: []domain.InstalledVersion{installedAs("react", "react", "18.3.1")},
			all:      []domain.PackageVersion{npmVersion("react", "18.3.1")},
			want:     "18.3.1",
		},
		{
			name:     "alias by the name it is declared under",
			dep:      constraint("react-old", "dependencies", "react", "^17.0.0"),
			topLevel: []domain.InstalledVersion{installedAs("react", "react", "18.3.1"), installedAs("react-old", "react", "17.0.2")},
			all:      []domain.PackageVersion{npmVersion("react", "17.0.2"), npmVersion("react", "18.3.1")},
			want:     "17.0.2",
		},
		{
			name:     "another package under that name",
			dep:      reactDep,
			topLevel: []domain.InstalledVersion{installedAs("react", "preact", "10.0.0")},
			all:      []domain.PackageVersion{npmVersion("preact", "10.0.0")},
			want:     "",
		},
		{
			name:     "only a nested copy",
			dep:      reactDep,
			topLevel: []domain.InstalledVersion{installedAs("vue", "vue", "3.4.21")},
			all:      []domain.PackageVersion{npmVersion("react", "18.2.0"), npmVersion("vue", "3.4.21")},
			want:     "",
		},
		{
			name: "no install paths: newest the requirement allows",
			dep:  reactDep,
			all:  []domain.PackageVersion{npmVersion("react", "17.0.2"), npmVersion("react", "18.2.0"), npmVersion("react", "18.3.1")},
			want: "18.3.1",
		},
		{
			name: "no install paths: the only one, outside the requirement",
			dep:  reactDep,
			all:  []domain.PackageVersion{npmVersion("react", "19.0.0")},
			want: "19.0.0",
		},
		{
			name: "no install paths: several, none allowed",
			dep:  reactDep,
			all:  []domain.PackageVersion{npmVersion("react", "16.14.0"), npmVersion("react", "19.0.0")},
			want: "",
		},
		{
			name: "no install paths: a tag and one install",
			dep:  constraint("react", "dependencies", "react", "latest"),
			all:  []domain.PackageVersion{npmVersion("react", "19.0.0")},
			want: "19.0.0",
		},
		{
			name: "not installed",
			dep:  reactDep,
			all:  []domain.PackageVersion{npmVersion("vue", "3.4.21")},
			want: "",
		},
		{
			name:     "no registry package",
			dep:      otherSpec("react", domain.SpecKindPath),
			topLevel: []domain.InstalledVersion{installedAs("react", "react", "18.3.1")},
			all:      []domain.PackageVersion{npmVersion("react", "18.3.1")},
			want:     "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				found := resolution(domain.LockfileStatusFound, lockPath)
				found.Installed.All = append(found.Installed.All, tt.all...)
				found.Installed.TopLevel = append(found.Installed.TopLevel, tt.topLevel...)
				analyzer, _ := analyzerResolving(found, nil)

				mustAnalyze(t, analyzer, packagePath, 1, "constraints")
				synctest.Wait()

				want := analysis.Installation{Status: domain.LockfileStatusFound, Lockfiles: []string{lockPath}, Version: tt.want}
				assertInstalled(t, analyzer, tt.dep, want)
			})
		})
	}
}

func TestInstalledWithoutChosenLockfile(t *testing.T) {
	tests := []struct {
		name       string
		resolution domain.Resolution
	}{
		{name: "no lock-file", resolution: resolution(domain.LockfileStatusMissing)},
		{name: "several lock-files", resolution: resolution(domain.LockfileStatusAmbiguous, "/project/bun.lock", lockPath)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				analyzer, _ := analyzerResolving(tt.resolution, nil)

				mustAnalyze(t, analyzer, packagePath, 1, "constraints")
				synctest.Wait()

				want := analysis.Installation{Status: tt.resolution.Status, Lockfiles: tt.resolution.Lockfiles}
				assertInstalled(t, analyzer, constraint("react", "dependencies", "react", "^18.0.0"), want)
			})
		})
	}
}

func TestInstalledUnknown(t *testing.T) {
	react := constraint("react", "dependencies", "react", "^18.0.0")

	t.Run("lock-file not read", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			analyzer, _ := analyzerResolving(domain.Resolution{}, fmt.Errorf("read lock-file: %w", domain.ErrParse))
			mustAnalyze(t, analyzer, packagePath, 1, "constraints")
			synctest.Wait()

			assertNotInstalled(t, analyzer, react)
		})
	})
	t.Run("before the lookup", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := testConfig(pendingClock(), newRegistry())
			analyzer, _ := newAnalyzer(cfg)
			mustAnalyze(t, analyzer, packagePath, 1, "constraints")
			synctest.Wait()

			assertNotInstalled(t, analyzer, react)
			analyzer.Forget(packageKey)
		})
	})
	t.Run("document not analyzed", func(t *testing.T) {
		assertNotInstalled(t, settledAnalyzer(), react)
	})
	t.Run("after Forget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			analyzer, _ := analyzerResolving(resolution(domain.LockfileStatusMissing), nil)
			mustAnalyze(t, analyzer, packagePath, 1, "constraints")
			synctest.Wait()

			analyzer.Forget(packageKey)

			assertNotInstalled(t, analyzer, react)
		})
	})
}

func TestResolverGetsTheManifest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		analyzer, resolver := analyzerResolving(resolution(domain.LockfileStatusMissing), nil)

		mustAnalyze(t, analyzer, packagePath, 1, "react and vue")
		synctest.Wait()

		got := resolver.resolved()
		if len(got) != 1 || got[0].Path != packagePath || len(got[0].Dependencies) != 2 {
			t.Errorf("resolved manifests = %+v, want the one of %s with two dependencies", got, packagePath)
		}
	})
}

func TestInstalledSurvivesEditsUntilResolvedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		react := constraint("react", "dependencies", "react", "^18.0.0")
		older := resolution(domain.LockfileStatusFound, lockPath)
		older.Installed.TopLevel = append(older.Installed.TopLevel, installedAs("react", "react", "18.2.0"))
		newer := resolution(domain.LockfileStatusFound, lockPath)
		newer.Installed.TopLevel = append(newer.Installed.TopLevel, installedAs("react", "react", "18.3.1"))
		analyzer, resolver := analyzerResolving(older, nil)
		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()

		release := resolver.holdNext()
		resolver.set(newer, nil)
		mustAnalyze(t, analyzer, packagePath, 2, "constraints")
		synctest.Wait()

		assertInstalled(t, analyzer, react, analysis.Installation{Status: domain.LockfileStatusFound, Lockfiles: []string{lockPath}, Version: "18.2.0"})

		close(release)
		synctest.Wait()

		assertInstalled(t, analyzer, react, analysis.Installation{Status: domain.LockfileStatusFound, Lockfiles: []string{lockPath}, Version: "18.3.1"})
	})
}

func TestResolutionIsLoggedWhenItChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		resolver := newResolver()
		resolver.set(resolution(domain.LockfileStatusAmbiguous, "/project/bun.lock", lockPath), nil)
		cfg := testConfig(settledClock(), newRegistry())
		cfg.Languages[0].Lockfiles = resolver
		cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
		analyzer, _ := newAnalyzer(cfg)

		for version := range int32(3) {
			mustAnalyze(t, analyzer, packagePath, version+1, "constraints")
			synctest.Wait()
		}
		resolver.set(domain.Resolution{}, fmt.Errorf("read lock-file: %w", errors.ErrUnsupported))
		mustAnalyze(t, analyzer, packagePath, 4, "constraints")
		synctest.Wait()

		if n := strings.Count(logs.String(), "lock-file not chosen"); n != 1 {
			t.Errorf("several lock-files logged %d times, want once:\n%s", n, logs.String())
		}
		if n := strings.Count(logs.String(), "lock-file format not supported"); n != 1 {
			t.Errorf("unsupported lock-file logged %d times, want once:\n%s", n, logs.String())
		}
	})
}

func TestDocumentsReading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		composerParser := stubParser{fileName: "composer.json", manifests: map[string]domain.Manifest{
			"vue": {Dependencies: []domain.Dependency{vue}},
		}}
		composerLocks := newResolver()
		composerLocks.names = []string{"composer.lock"}
		cfg := testConfig(settledClock(), newRegistry())
		cfg.Languages = append(cfg.Languages, domain.Language{
			Manifests: composerParser, Registry: newRegistry(), Versions: semver.NPM(), Lockfiles: composerLocks, Vulnerabilities: newVulnerabilities(),
		})
		analyzer, _ := newAnalyzer(cfg)
		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		mustAnalyze(t, analyzer, otherPath, 1, "vue")
		mustAnalyze(t, analyzer, "/project/composer.json", 1, "vue")
		synctest.Wait()

		tests := []struct {
			path string
			want []string
		}{
			{path: "/project/package-lock.json", want: []string{packageKey, otherKey}},
			{path: "/elsewhere/bun.lock", want: []string{packageKey, otherKey}},
			{path: "/project/composer.lock", want: []string{"file:///project/composer.json"}},
			{path: "/project/yarn.lock", want: []string{}},
			{path: "/project/package.json", want: []string{}},
		}
		for _, tt := range tests {
			if got := analyzer.DocumentsReading(tt.path); !slices.Equal(got, tt.want) {
				t.Errorf("DocumentsReading(%q) = %v, want %v", tt.path, got, tt.want)
			}
		}
		if got, want := analyzer.LockfileNames(), []string{"bun.lock", "composer.lock", "package-lock.json"}; !slices.Equal(got, want) {
			t.Errorf("LockfileNames = %v, want %v", got, want)
		}
	})
}

func analyzerResolving(found domain.Resolution, err error) (*analysis.Analyzer, *fakeResolver) {
	resolver := newResolver()
	resolver.set(found, err)
	cfg := testConfig(settledClock(), newRegistry())
	cfg.Languages[0].Lockfiles = resolver
	analyzer, _ := newAnalyzer(cfg)
	return analyzer, resolver
}

func assertInstalled(t *testing.T, analyzer *analysis.Analyzer, dep domain.Dependency, want analysis.Installation) {
	t.Helper()
	got, ok := analyzer.Installed(packageKey, dep)
	if !ok {
		t.Fatalf("Installed(%s) reported nothing, want %+v", dep.Name, want)
	}
	if got.Status != want.Status || got.Version != want.Version || !slices.Equal(got.Lockfiles, want.Lockfiles) {
		t.Errorf("Installed(%s) = %+v, want %+v", dep.Name, got, want)
	}
}

func assertNotInstalled(t *testing.T, analyzer *analysis.Analyzer, dep domain.Dependency) {
	t.Helper()
	if got, ok := analyzer.Installed(packageKey, dep); ok {
		t.Errorf("Installed(%s) = %+v, want nothing", dep.Name, got)
	}
}

func installedAs(dependency, pkg, version string) domain.InstalledVersion {
	return domain.InstalledVersion{DependencyName: dependency, PackageVersion: npmVersion(pkg, version)}
}

func npmVersion(pkg, version string) domain.PackageVersion {
	return domain.PackageVersion{Package: domain.Package{Ecosystem: "npm", Name: pkg}, Version: version}
}
