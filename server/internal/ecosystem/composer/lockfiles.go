package composer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/lockfile"
)

func NewLockfileResolver(reader *lockfile.Reader) *LockfileResolver {
	return &LockfileResolver{reader: reader}
}

func (r *LockfileResolver) LockfileNames() []string {
	return []string{lockfileName}
}

// Resolve reads composer.lock next to the manifest, with versions stripped of their leading v as the
// registry's are.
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
	return domain.Resolution{Status: domain.LockfileStatusFound, Lockfiles: []string{path}, Installed: withoutPrefixes(installed)}, nil
}

func withoutPrefixes(installed domain.InstalledPackages) domain.InstalledPackages {
	all := make([]domain.PackageVersion, 0, len(installed.All))
	for _, pv := range installed.All {
		pv.Version = withoutPrefix(pv.Version)
		all = append(all, pv)
	}
	topLevel := make([]domain.InstalledVersion, 0, len(installed.TopLevel))
	for _, top := range installed.TopLevel {
		top.Version = withoutPrefix(top.Version)
		topLevel = append(topLevel, top)
	}
	return domain.InstalledPackages{All: all, TopLevel: topLevel}
}
