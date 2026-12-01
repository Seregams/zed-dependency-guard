package lockfile

import (
	"context"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/cache"
)

type ParseFunc func(ctx context.Context, source domain.Source) (domain.InstalledPackages, error)

type Reader struct {
	parse     ParseFunc
	installed *cache.Cache[domain.InstalledPackages]
}

type Install struct {
	Name         string
	Version      string
	TopLevelName string
}
