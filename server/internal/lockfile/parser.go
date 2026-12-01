package lockfile

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func NewParser(ecosystem domain.Ecosystem) Parser {
	return Parser{ecosystem: ecosystem}
}

func (p Parser) Parse(ctx context.Context, source domain.LockfileSource) (domain.InstalledPackages, error) {
	read, ok := formats[filepath.Base(source.Path)]
	if !ok {
		return domain.InstalledPackages{}, fmt.Errorf("parse %s: %w", source.Path, errors.ErrUnsupported)
	}
	installs, err := read(ctx, source)
	if err != nil {
		return domain.InstalledPackages{}, fmt.Errorf("parse %s: %w: %w", source.Path, domain.ErrParse, err)
	}
	return installedPackages(p.ecosystem, installs), nil
}

func installedPackages(ecosystem domain.Ecosystem, installs []install) domain.InstalledPackages {
	all := []domain.PackageVersion{}
	topLevel := []domain.InstalledVersion{}
	for _, in := range installs {
		pv := domain.PackageVersion{Package: domain.Package{Ecosystem: ecosystem, Name: in.name}, Version: in.version}
		all = append(all, pv)
		if in.topLevel {
			topLevel = append(topLevel, domain.InstalledVersion{DependencyName: in.folder, PackageVersion: pv})
		}
	}
	slices.SortFunc(all, func(a, b domain.PackageVersion) int {
		return cmp.Or(strings.Compare(a.Package.Name, b.Package.Name), strings.Compare(a.Version, b.Version))
	})
	slices.SortFunc(topLevel, func(a, b domain.InstalledVersion) int {
		return strings.Compare(a.DependencyName, b.DependencyName)
	})
	return domain.InstalledPackages{All: slices.Compact(all), TopLevel: topLevel}
}
