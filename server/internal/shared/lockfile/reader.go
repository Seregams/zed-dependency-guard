package lockfile

import (
	"context"
	"fmt"
	"io/fs"
	"os"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/cache"
)

func NewReader(parse ParseFunc) *Reader {
	installed := cache.DefaultConfig()
	installed.MaxEntries = maxCachedLockfiles
	return &Reader{parse: parse, installed: cache.New[domain.InstalledPackages](installed)}
}

func (r *Reader) Read(ctx context.Context, path string, info fs.FileInfo) (domain.InstalledPackages, error) {
	key := fmt.Sprintf(cacheKeyFormat, path, info.Size(), info.ModTime().UnixNano())
	installed, err := r.installed.GetOrFetch(ctx, key, func(ctx context.Context) (domain.InstalledPackages, error) {
		text, err := os.ReadFile(path)
		if err != nil {
			return domain.InstalledPackages{}, fmt.Errorf("read %s: %w", path, err)
		}
		installed, err := r.parse(ctx, domain.Source{Path: path, Text: string(text)})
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
