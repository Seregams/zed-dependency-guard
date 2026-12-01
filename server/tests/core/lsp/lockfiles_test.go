package lsp_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/Seregams/zed-dependency-guard/server/tests/internal/golden"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

const lockedManifest = `{
  "dependencies": {
    "react": "^18.2.0"
  }
}`

const reactLock = `{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/react": {"version": "18.3.1", "resolved": "https://registry.npmjs.org/react/-/react-18.3.1.tgz"}
  }
}`

const reactBunLock = `{"lockfileVersion": 1, "packages": {"react": ["react@18.3.1", "", {}, "sha512-a"]}}`

const reactPnpmLock = `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      react:
        specifier: ^18.2.0
        version: 18.3.1

packages:
  react@18.3.1:
    resolution: {integrity: sha512-a}
`

const reactYarnLock = `react@^18.2.0:
  version "18.3.1"
  resolved "https://registry.yarnpkg.com/react/-/react-18.3.1.tgz"
`

func TestHoverShowsInstalledVersion(t *testing.T) {
	tests := []struct {
		name     string
		lockfile map[string]string
		golden   string
	}{
		{name: "package-lock", lockfile: map[string]string{"package-lock.json": reactLock}, golden: "installed version.md"},
		{name: "bun.lock", lockfile: map[string]string{"bun.lock": reactBunLock}, golden: "installed version.md"},
		{name: "pnpm-lock", lockfile: map[string]string{"pnpm-lock.yaml": reactPnpmLock}, golden: "installed version.md"},
		{name: "yarn.lock", lockfile: map[string]string{"yarn.lock": reactYarnLock}, golden: "installed version.md"},
		{name: "two lock-files", lockfile: map[string]string{"package-lock.json": reactLock, "bun.lock": reactBunLock}, golden: "several lock-files.md"},
		{name: "no lock-file", lockfile: map[string]string{}, golden: "not installed.md"},
		{name: "lock-file without the dependency", lockfile: map[string]string{"package-lock.json": `{"lockfileVersion": 3, "packages": {}}`}, golden: "not installed.md"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, text := range tt.lockfile {
				writeFile(t, filepath.Join(dir, name), text)
			}
			uri := manifestURI(dir)
			s := startSessionWithClock(t, immediateVersionChecks{})
			s.mustCall(t, "initialize", refreshingClient())
			s.mustNotify(t, "textDocument/didOpen", didOpen(uri, 1, lockedManifest).params)
			s.waitRefresh(t)

			got, ok := s.hover(t, uri, 2, 6)
			if !ok {
				t.Fatal("hover = null")
			}

			golden.AssertText(t, filepath.Join(hoverGoldens, tt.golden), got.Contents.Value+"\n")
		})
	}
}

func TestLockfileChangeResolvesAgain(t *testing.T) {
	dir := t.TempDir()
	uri := manifestURI(dir)
	s := startSessionWithClock(t, immediateVersionChecks{})
	s.mustCall(t, "initialize", refreshingClient())
	s.mustNotify(t, "textDocument/didOpen", didOpen(uri, 1, lockedManifest).params)
	s.waitRefresh(t)
	if got, _ := s.hover(t, uri, 2, 6); strings.Contains(got.Contents.Value, "Installed version") {
		t.Fatalf("hover before the lock-file exists:\n%s", got.Contents.Value)
	}

	lockPath := filepath.Join(dir, "package-lock.json")
	writeFile(t, lockPath, reactLock)
	s.mustNotify(t, "workspace/didChangeWatchedFiles", watchedFileChange(lockPath))
	s.waitRefresh(t)

	if got, _ := s.hover(t, uri, 2, 6); !strings.Contains(got.Contents.Value, "Installed version: 18.3.1") {
		t.Errorf("hover after the lock-file appeared:\n%s", got.Contents.Value)
	}
}

func TestUnrelatedFileChangeIsIgnored(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := startSessionWithClock(t, immediateVersionChecks{})
		s.mustCall(t, "initialize", refreshingClient())
		s.mustNotify(t, "textDocument/didOpen", didOpen(outdatedURI, 1, lockedManifest).params)
		s.waitRefresh(t)

		s.mustNotify(t, "workspace/didChangeWatchedFiles", watchedFileChange("/project/README.md"))
		s.mustNotify(t, "workspace/didChangeWatchedFiles", map[string]any{"changes": "not a list"})
		synctest.Wait()
		s.waitProcessed(t)

		if n := s.client.ReceivedRequests("workspace/inlayHint/refresh"); n != 0 {
			t.Errorf("got %d refresh requests after changes of no lock-file", n)
		}
	})
}

func TestLockfileWatchersAreRegistered(t *testing.T) {
	s := startSession(t)
	params := lspclient.InitializeParams()
	params["capabilities"] = map[string]any{"workspace": map[string]any{"didChangeWatchedFiles": map[string]any{"dynamicRegistration": true}}}
	s.mustCall(t, "initialize", params)
	s.mustNotify(t, "initialized", map[string]any{})

	req, err := s.client.WaitRequest("client/registerCapability")
	if err != nil {
		t.Fatalf("wait for registration: %v", err)
	}
	if err := s.client.Respond(*req.ID, nil); err != nil {
		t.Fatalf("answer registration: %v", err)
	}

	var got struct {
		Registrations []struct {
			ID              string `json:"id"`
			Method          string `json:"method"`
			RegisterOptions struct {
				Watchers []struct {
					GlobPattern string `json:"globPattern"`
				} `json:"watchers"`
			} `json:"registerOptions"`
		} `json:"registrations"`
	}
	if err := json.Unmarshal(req.Params, &got); err != nil {
		t.Fatalf("decode registration %s: %v", req.Params, err)
	}
	if len(got.Registrations) != 1 || got.Registrations[0].Method != "workspace/didChangeWatchedFiles" {
		t.Fatalf("registrations = %s, want one for workspace/didChangeWatchedFiles", req.Params)
	}
	patterns := []string{}
	for _, watcher := range got.Registrations[0].RegisterOptions.Watchers {
		patterns = append(patterns, watcher.GlobPattern)
	}
	want := []string{"**/bun.lock", "**/bun.lockb", "**/composer.lock", "**/npm-shrinkwrap.json", "**/package-lock.json", "**/pnpm-lock.yaml", "**/yarn.lock"}
	if !slices.Equal(patterns, want) {
		t.Errorf("watched patterns = %v, want %v", patterns, want)
	}
}

func TestLockfileWatchersNeedDynamicRegistration(t *testing.T) {
	s := startSession(t)
	s.mustCall(t, "initialize", lspclient.InitializeParams())
	s.mustNotify(t, "initialized", map[string]any{})
	s.waitProcessed(t)

	if n := s.client.ReceivedRequests("client/registerCapability"); n != 0 {
		t.Errorf("got %d registrations from a client without dynamic registration of watched files", n)
	}
}

func manifestURI(dir string) string {
	return "file://" + filepath.ToSlash(filepath.Join(dir, "package.json"))
}

func watchedFileChange(path string) map[string]any {
	return map[string]any{"changes": []map[string]any{{"uri": "file://" + filepath.ToSlash(path), "type": 1}}}
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
