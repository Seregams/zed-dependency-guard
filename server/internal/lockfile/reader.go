package lockfile

import (
	"context"
	"fmt"
	"io/fs"
	"os"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func NewReader(parser domain.LockfileParser, installed *cache.Cache[domain.InstalledPackages]) *Reader {
	return &Reader{parser: parser, installed: installed}
}

// Read parses the lock-file at path through the cache, keyed by the path, size and modification time info
// gives, so an unchanged file is parsed once.
func (r *Reader) Read(ctx context.Context, path string, info fs.FileInfo) (domain.InstalledPackages, error) {
	key := fmt.Sprintf(cacheKeyFormat, path, info.Size(), info.ModTime().UnixNano())
	installed, err := r.installed.GetOrFetch(ctx, key, func(ctx context.Context) (domain.InstalledPackages, error) {
		text, err := os.ReadFile(path)
		if err != nil {
			return domain.InstalledPackages{}, fmt.Errorf("read %s: %w", path, err)
		}
		installed, err := r.parser.Parse(ctx, domain.LockfileSource{Path: path, Text: string(text)})
		if err != nil {
			return domain.InstalledPackages{}, fmt.Errorf("read lock-file: %w", err)
		}
		return installed, nil
	})
	if err != nil {
		return domain.InstalledPackages{}, fmt.Errorf("installed packages: %w", err)
	}
	return installed, nil
}
