package javascript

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

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/lockfile"
)

func readBunLock(ctx context.Context, source domain.Source) ([]lockfile.Install, error) {
	return extract(ctx, bunlock.Extractor{}, source)
}

func readYarnLock(ctx context.Context, source domain.Source) ([]lockfile.Install, error) {
	return extract(ctx, yarnlock.Extractor{}, source)
}

func readPnpmLock(ctx context.Context, source domain.Source) ([]lockfile.Install, error) {
	return extract(ctx, pnpmlock.Extractor{}, domain.Source{Path: source.Path, Text: pnpmMainDocument(source.Text)})
}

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

func extract(ctx context.Context, ex filesystem.Extractor, source domain.Source) (installs []lockfile.Install, err error) {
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
	installs = []lockfile.Install{}
	for _, p := range inventory.Packages {
		if hasOwnVersion(p) {
			installs = append(installs, lockfile.Install{Name: p.Name, Version: p.Version})
		}
	}
	return installs, nil
}

func hasOwnVersion(p *extractor.Package) bool {
	fromGit := p.SourceCode != nil && p.SourceCode.Commit != ""
	return !fromGit && p.Version != yarnLocalVersion && lockedVersionPattern.MatchString(p.Version)
}
