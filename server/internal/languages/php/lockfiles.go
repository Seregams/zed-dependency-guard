package php

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/lockfile"
)

func NewLockfileResolver(reader *lockfile.Reader) *LockfileResolver {
	return &LockfileResolver{reader: reader}
}

func (r *LockfileResolver) LockfileNames() []string {
	return []string{lockfileName}
}

func (r *LockfileResolver) Resolve(ctx context.Context, manifest domain.Manifest) (domain.Resolution, error) {
	path := filepath.Join(filepath.Dir(manifest.Path), lockfileName)
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
		return domain.Resolution{
			Status:    domain.LockfileStatusMissing,
			Lockfiles: []string{},
			Installed: domain.InstalledPackages{All: []domain.PackageVersion{}, TopLevel: []domain.InstalledVersion{}},
		}, nil
	}
	if err != nil {
		return domain.Resolution{}, fmt.Errorf("find lock-file of %s: stat %s: %w", manifest.Path, path, err)
	}

	installed, err := r.reader.Read(ctx, path, info)
	if err != nil {
		return domain.Resolution{}, fmt.Errorf("resolve %s: %w", manifest.Path, err)
	}
	return domain.Resolution{Status: domain.LockfileStatusFound, Lockfiles: []string{path}, Installed: installed}, nil
}
