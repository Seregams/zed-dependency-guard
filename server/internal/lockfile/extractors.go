package lockfile

import (
	"context"
	"fmt"
	"strings"
	"testing/fstest"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/bunlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/pnpmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/yarnlock"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func readBunLock(ctx context.Context, source domain.LockfileSource) ([]install, error) {
	return extract(ctx, bunlock.Extractor{}, source)
}

func readYarnLock(ctx context.Context, source domain.LockfileSource) ([]install, error) {
	return extract(ctx, yarnlock.Extractor{}, source)
}

func readPnpmLock(ctx context.Context, source domain.LockfileSource) ([]install, error) {
	return extract(ctx, pnpmlock.Extractor{}, domain.LockfileSource{Path: source.Path, Text: pnpmMainDocument(source.Text)})
}

// pnpmMainDocument keeps the last YAML document: pnpm writes the project's lock-file after a document for the
// tools it installs itself.
func pnpmMainDocument(text string) string {
	for end := len(text); end > 0; {
		start := strings.LastIndexByte(text[:end-1], '\n') + 1
		if strings.TrimRight(text[start:end], "\r\n") == yamlDocumentSeparator {
			return text[end:]
		}
		end = start
	}
	return text
}

// extract reads a lock-file with an osv-scalibr extractor and turns its panic on unexpected input into an
// error.
func extract(ctx context.Context, ex filesystem.Extractor, source domain.LockfileSource) (installs []install, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s panicked: %v", ex.Name(), r)
		}
	}()

	inventory, err := ex.Extract(ctx, &filesystem.ScanInput{
		FS:     fstest.MapFS{},
		Path:   source.Path,
		Reader: strings.NewReader(source.Text),
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ex.Name(), err)
	}
	installs = []install{}
	for _, p := range inventory.Packages {
		if hasOwnVersion(p) {
			installs = append(installs, install{name: p.Name, version: p.Version})
		}
	}
	return installs, nil
}

// hasOwnVersion leaves out installs from git, workspaces, links, files and URLs, which carry a commit, a
// protocol or 0.0.0-use.local instead of a version.
func hasOwnVersion(p *extractor.Package) bool {
	fromGit := p.SourceCode != nil && p.SourceCode.Commit != ""
	return !fromGit && p.Version != yarnLocalVersion && versionStartPattern.MatchString(p.Version)
}
