package lockfile

import (
	"cmp"
	"slices"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func InstalledPackages(ecosystem domain.Ecosystem, installs []Install) domain.InstalledPackages {
	all := []domain.PackageVersion{}
	topLevel := []domain.InstalledVersion{}
	for _, install := range installs {
		pv := domain.PackageVersion{Package: domain.Package{Ecosystem: ecosystem, Name: install.Name}, Version: install.Version}
		all = append(all, pv)
		if install.TopLevelName != "" {
			topLevel = append(topLevel, domain.InstalledVersion{DependencyName: install.TopLevelName, PackageVersion: pv})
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
