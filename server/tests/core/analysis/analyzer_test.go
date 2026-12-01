package analysis_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/semver"
)

var (
	react = domain.Dependency{
		Name:      "react",
		NameRange: domain.ByteRange{Start: 10, End: 17},
		SpecRange: domain.ByteRange{Start: 19, End: 27},
	}
	vue = domain.Dependency{
		Name:      "vue",
		NameRange: domain.ByteRange{Start: 30, End: 35},
		SpecRange: domain.ByteRange{Start: 37, End: 45},
	}
	movedVue    = withRanges(constraint("vue", "dependencies", "vue", "~3.4.0"), 100, 105)
	reactLatest = domain.LatestVersions{Stable: "19.0.0", Compatible: "18.3.1", SameMajor: "18.3.1", StableOutsideRequirement: true}
	vueLatest   = domain.LatestVersions{Stable: "3.5.13", Compatible: "3.4.21", SameMajor: "3.5.13", StableOutsideRequirement: true}
	npmParser   = stubParser{fileName: "package.json", manifests: map[string]domain.Manifest{
		"react and vue": {Path: packagePath, Dependencies: []domain.Dependency{react, vue}},
		"vue":           {Path: packagePath, Dependencies: []domain.Dependency{vue}},
		"constraints": {Dependencies: []domain.Dependency{
			constraint("react", "dependencies", "react", "^18.0.0"),
			constraint("vue", "dependencies", "vue", "~3.4.0"),
		}},
		compactText: {Dependencies: []domain.Dependency{
			declaredAt("react", "^18.0.0", 1),
			declaredAt("vue", "~3.4.0", 19),
		}},
		"react changed": {Dependencies: []domain.Dependency{
			constraint("react", "dependencies", "react", "^19.0.0"),
			movedVue,
		}},
		"lint only": {Dependencies: []domain.Dependency{
			constraint("lint", "devDependencies", "lint", "^9.39.2"),
		}},
		"private only": {Dependencies: []domain.Dependency{
			constraint("private", "dependencies", "private", "^1.0.0"),
		}},
		"chain only": {Dependencies: []domain.Dependency{
			constraint("chain", "dependencies", "chain", "^1.0.0"),
		}},
		"old only": {Dependencies: []domain.Dependency{
			constraint("old", "dependencies", "old", "^1.0.0"),
		}},
		"next only": {Dependencies: []domain.Dependency{
			constraint("next", "dependencies", "next", "^1.0.0"),
		}},
		"written": {Dependencies: []domain.Dependency{
			written(constraint("caret", "dependencies", "react", "^18.0.0"), 40),
			written(constraint("spaced", "dependencies", "react", ">= 18.0.0"), 60),
			written(constraint("alias", "dependencies", "react", "~18.2.0"), 92),
			written(constraint("range", "dependencies", "react", ">=18 <20"), 120),
			constraint("escaped", "dependencies", "react", "^18.1.0"),
		}},
		"react only": {Dependencies: []domain.Dependency{
			constraint("react", "dependencies", "react", "^18.0.0"),
		}},
		"other specs": {Dependencies: []domain.Dependency{
			otherSpec("lodash", domain.SpecKindTag),
			constraint("react", "dependencies", "react", "^18.0.0"),
			otherSpec("ui", domain.SpecKindWorkspace),
			otherSpec("local", domain.SpecKindPath),
			otherSpec("repo", domain.SpecKindGit),
			otherSpec("tarball", domain.SpecKindURL),
			otherSpec("catalog-dep", domain.SpecKindUnsupported),
			platform("php", ">=8.1"),
		}},
		"failures": {Dependencies: []domain.Dependency{
			constraint("react", "dependencies", "react", "^18.0.0"),
			constraint("left-pad", "dependencies", "left-pad", "^1.0.0"),
			constraint("private", "dependencies", "private", "^2.0.0"),
			constraint("vue", "dependencies", "vue", "^^3"),
		}},
		"declared twice": {Dependencies: []domain.Dependency{
			constraint("react", "dependencies", "react", "^18.0.0"),
			constraint("react-legacy", "devDependencies", "react", "~17.0.0"),
		}},
		"five packages": {Dependencies: []domain.Dependency{
			constraint("a", "dependencies", "a", "^1.0.0"),
			constraint("b", "dependencies", "b", "^1.0.0"),
			constraint("c", "dependencies", "c", "^1.0.0"),
			constraint("d", "dependencies", "d", "^1.0.0"),
			constraint("e", "dependencies", "e", "^1.0.0"),
		}},
	}}
)

func TestDependencyAt(t *testing.T) {
	tests := []struct {
		name   string
		offset int
		want   string
	}{
		{name: "before the name", offset: 9},
		{name: "first byte of the name", offset: 10, want: "react"},
		{name: "between name and spec", offset: 18, want: "react"},
		{name: "last byte of the spec", offset: 26, want: "react"},
		{name: "end of the spec", offset: 27},
		{name: "between dependencies", offset: 28},
		{name: "second dependency", offset: 40, want: "vue"},
		{name: "negative offset", offset: -1},
	}

	analyzer := settledAnalyzer()
	mustAnalyze(t, analyzer, packagePath, 1, "react and vue")

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := analyzer.DependencyAt(packageKey, 1, tt.offset)

			if ok != (tt.want != "") || got.Name != tt.want {
				t.Errorf("DependencyAt(%d) = %q (found %v), want %q", tt.offset, got.Name, ok, tt.want)
			}
		})
	}
}

func TestDependencyAtAnotherVersion(t *testing.T) {
	analyzer := settledAnalyzer()
	mustAnalyze(t, analyzer, packagePath, 2, "react and vue")

	for _, version := range []int32{1, 3} {
		t.Run(fmt.Sprintf("version %d", version), func(t *testing.T) {
			if got, ok := analyzer.DependencyAt(packageKey, version, 12); ok {
				t.Errorf("found %q in a result for version 2", got.Name)
			}
		})
	}
}

func TestAnalyzeReplacesResult(t *testing.T) {
	analyzer := settledAnalyzer()
	mustAnalyze(t, analyzer, packagePath, 1, "react and vue")

	mustAnalyze(t, analyzer, packagePath, 2, "vue")

	if got, ok := analyzer.DependencyAt(packageKey, 2, 12); ok {
		t.Errorf("found %q, which version 2 no longer declares", got.Name)
	}
	if got, ok := analyzer.DependencyAt(packageKey, 2, 40); !ok || got.Name != "vue" {
		t.Errorf("DependencyAt = %q (found %v), want vue", got.Name, ok)
	}
}

func TestAnalyzeFailureDropsOlderResult(t *testing.T) {
	analyzer := settledAnalyzer()
	mustAnalyze(t, analyzer, packagePath, 1, "react and vue")

	err := analyzer.Analyze(t.Context(), document(packagePath, 2, "broken"))

	if !errors.Is(err, domain.ErrParse) {
		t.Fatalf("Analyze error = %v, want ErrParse", err)
	}
	if got, ok := analyzer.DependencyAt(packageKey, 1, 12); ok {
		t.Errorf("found %q from the version before the failed parse", got.Name)
	}
}

func TestForget(t *testing.T) {
	analyzer := settledAnalyzer()
	mustAnalyze(t, analyzer, packagePath, 1, "react and vue")

	analyzer.Forget(packageKey)
	analyzer.Forget("file:///never/analyzed")

	if got, ok := analyzer.DependencyAt(packageKey, 1, 12); ok {
		t.Errorf("found %q after Forget", got.Name)
	}
}

func TestAnalyzeKeepsDocumentsApart(t *testing.T) {
	analyzer := settledAnalyzer()
	mustAnalyze(t, analyzer, packagePath, 1, "react and vue")

	mustAnalyze(t, analyzer, otherPath, 1, "vue")

	if got, ok := analyzer.DependencyAt(packageKey, 1, 12); !ok || got.Name != "react" {
		t.Errorf("first document: DependencyAt = %q (found %v), want react", got.Name, ok)
	}
	if got, ok := analyzer.DependencyAt(otherKey, 1, 12); ok {
		t.Errorf("second document: found %q, which it does not declare", got.Name)
	}
}

func TestAnalyzerChoosesParserByPath(t *testing.T) {
	composerParser := stubParser{fileName: "composer.json", manifests: map[string]domain.Manifest{
		"react and vue": {Dependencies: []domain.Dependency{vue}},
	}}
	cfg := testConfig(settledClock(), newRegistry())
	cfg.Languages = append(cfg.Languages, domain.Language{
		Manifests: composerParser, Registry: newRegistry(), Versions: semver.NPM(), Lockfiles: newResolver(), Vulnerabilities: newVulnerabilities(),
	})
	analyzer, _ := newAnalyzer(cfg)

	mustAnalyze(t, analyzer, "/project/composer.json", 1, "react and vue")

	if got, ok := analyzer.DependencyAt("file:///project/composer.json", 1, 40); !ok || got.Name != "vue" {
		t.Errorf("DependencyAt = %q (found %v), want vue from the composer parser", got.Name, ok)
	}
}

func TestAnalyzerSupports(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{path: "/project/package.json", want: true},
		{path: "/project/tsconfig.json", want: false},
	}

	analyzer := settledAnalyzer()
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got := analyzer.Supports(tt.path); got != tt.want {
				t.Errorf("Supports(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestAnalyzeUnsupportedDocument(t *testing.T) {
	analyzer := settledAnalyzer()

	err := analyzer.Analyze(t.Context(), document("/project/tsconfig.json", 1, "react and vue"))

	if !errors.Is(err, analysis.ErrUnsupportedDocument) {
		t.Errorf("Analyze error = %v, want ErrUnsupportedDocument", err)
	}
}

func TestAnalyzerConcurrentAccess(t *testing.T) {
	analyzer := settledAnalyzer()
	var wg sync.WaitGroup

	for i := range 20 {
		path := fmt.Sprintf("/project/packages/%d/package.json", i%4)
		wg.Go(func() {
			if err := analyzer.Analyze(context.Background(), document(path, int32(i), "react and vue")); err != nil {
				t.Errorf("Analyze: %v", err)
			}
			analyzer.DependencyAt("file://"+path, int32(i), 12)
			analyzer.Forget("file://" + path)
		})
	}
	wg.Wait()
}

func TestDetails(t *testing.T) {
	tests := []struct {
		name    string
		analyze bool
		dep     domain.Dependency
		want    domain.PackageDetails
		wantErr error
	}{
		{
			name:    "package of an analyzed document",
			analyze: true,
			dep:     constraint("react", "dependencies", "react", "^18.0.0"),
			want:    domain.PackageDetails{Description: "React is a JavaScript library for building user interfaces.", Homepage: "https://react.dev/"},
		},
		{
			name:    "alias asks about its target",
			analyze: true,
			dep:     constraint("react-legacy", "dependencies", "react", "~17.0.0"),
			want:    domain.PackageDetails{Description: "React is a JavaScript library for building user interfaces.", Homepage: "https://react.dev/"},
		},
		{
			name:    "registry failure",
			analyze: true,
			dep:     constraint("left-pad", "dependencies", "left-pad", "^1.0.0"),
			wantErr: domain.ErrNotFound,
		},
		{
			name:    "document not analyzed",
			dep:     constraint("react", "dependencies", "react", "^18.0.0"),
			wantErr: analysis.ErrNotAnalyzed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			analyzer := settledAnalyzer()
			if tt.analyze {
				mustAnalyze(t, analyzer, packagePath, 1, "react only")
			}

			got, err := analyzer.Details(t.Context(), packageKey, tt.dep)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Details error = %v, want %v", err, tt.wantErr)
			}
			if got.Description != tt.want.Description || got.Homepage != tt.want.Homepage {
				t.Errorf("Details = %+v, want %+v", got, tt.want)
			}
		})
	}
}
