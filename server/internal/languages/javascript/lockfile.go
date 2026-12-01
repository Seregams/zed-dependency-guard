package javascript

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/lockfile"
)

func ParseLockfile(ctx context.Context, source domain.Source) (domain.InstalledPackages, error) {
	read, ok := lockfileFormats[filepath.Base(source.Path)]
	if !ok {
		return domain.InstalledPackages{}, fmt.Errorf("parse %s: %w", source.Path, errors.ErrUnsupported)
	}
	installs, err := read(ctx, source)
	if err != nil {
		return domain.InstalledPackages{}, fmt.Errorf("parse %s: %w: %w", source.Path, domain.ErrParse, err)
	}
	return lockfile.InstalledPackages(Ecosystem, installs), nil
}
