package npm

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/lockfile"
)

func NewLockfileResolver(reader *lockfile.Reader) *LockfileResolver {
	return &LockfileResolver{reader: reader}
}

func (r *LockfileResolver) LockfileNames() []string {
	names := []string{}
	for _, manager := range packageManagers {
		names = append(names, manager.lockfiles...)
	}
	return names
}

// Resolve takes the lock-file of the package manager the packageManager field names. Without the field, the
// lock-file of a single manager is chosen, and those of several leave the choice open.
func (r *LockfileResolver) Resolve(ctx context.Context, manifest domain.Manifest) (domain.Resolution, error) {
	present, err := presentLockfiles(filepath.Dir(manifest.Path))
	if err != nil {
		return domain.Resolution{}, fmt.Errorf("find lock-files of %s: %w", manifest.Path, err)
	}

	candidates := present
	if declared := declaredManager(manifest.PackageManager); declared != "" {
		candidates = []lockfileFile{}
		for _, file := range present {
			if file.manager == declared {
				candidates = append(candidates, file)
			}
		}
	}

	switch len(candidates) {
	case 0:
		return unresolved(domain.LockfileStatusMissing, candidates), nil
	case 1:
		installed, err := r.reader.Read(ctx, candidates[0].path, candidates[0].info)
		if err != nil {
			return domain.Resolution{}, fmt.Errorf("resolve %s: %w", manifest.Path, err)
		}
		return domain.Resolution{Status: domain.LockfileStatusFound, Lockfiles: []string{candidates[0].path}, Installed: installed}, nil
	default:
		return unresolved(domain.LockfileStatusAmbiguous, candidates), nil
	}
}

func presentLockfiles(dir string) ([]lockfileFile, error) {
	present := []lockfileFile{}
	for _, manager := range packageManagers {
		for _, name := range manager.lockfiles {
			path := filepath.Join(dir, name)
			info, err := os.Stat(path)
			if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("stat %s: %w", path, err)
			}
			present = append(present, lockfileFile{manager: manager.name, path: path, info: info})
			break
		}
	}
	return present, nil
}

func declaredManager(field string) string {
	name, _, _ := strings.Cut(field, packageManagerVersionMarker)
	return strings.TrimSpace(name)
}

func unresolved(status domain.LockfileStatus, candidates []lockfileFile) domain.Resolution {
	paths := []string{}
	for _, file := range candidates {
		paths = append(paths, file.path)
	}
	return domain.Resolution{
		Status:    status,
		Lockfiles: paths,
		Installed: domain.InstalledPackages{All: []domain.PackageVersion{}, TopLevel: []domain.InstalledVersion{}},
	}
}
