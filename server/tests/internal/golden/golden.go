package golden

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func AssertJSON(t *testing.T, path string, got []byte) {
	t.Helper()

	var pretty bytes.Buffer
	if err := json.Indent(&pretty, got, "", "  "); err != nil {
		t.Fatalf("indent JSON %s: %v", got, err)
	}
	pretty.WriteByte('\n')
	assertFile(t, path, pretty.Bytes())
}

func AssertInstalled(t *testing.T, path string, installed domain.InstalledPackages) {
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
	AssertJSON(t, path, data)
}

func AssertText(t *testing.T, path string, got string) {
	t.Helper()
	assertFile(t, path, []byte(got))
}

func assertFile(t *testing.T, path string, got []byte) {
	t.Helper()

	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("create golden dir: %v", err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatalf("write golden file: %v", err)
		}
		return
	}

	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden file (run with -update to create it): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s mismatch\n got:\n%s\nwant:\n%s", path, got, want)
	}
}
