package analysis

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func (a *Analyzer) checkVersions(ctx context.Context, run checkRun) {
	if err := a.cfg.Clock.Sleep(ctx, a.cfg.Debounce); err != nil {
		return
	}

	stored := make(chan struct{}, 1)
	finished, finish := context.WithCancel(ctx)
	defer finish()
	go a.notifyStored(ctx, finished, run, stored)

	var wg sync.WaitGroup
	wg.Go(func() {
		resolution, err := run.language.Lockfiles.Resolve(ctx, run.manifest)
		a.storeResolutionIfCurrent(run, installation{resolution: resolution, err: err})
		if err == nil && run.settings.CheckVulnerabilities && a.checkVulnerabilities(ctx, run, resolution) {
			signal(stored)
		}
	})
	for _, pkg := range constrainedPackages(run.manifest) {
		wg.Go(func() {
			metadata, err := a.fetch(ctx, run.language.Registry, pkg)
			if a.storeIfCurrent(run, versionResultsOf(run, pkg, metadata, err)) {
				signal(stored)
			}
		})
	}
	wg.Wait()
	a.dropRemovedIfCurrent(run)
	finish()
	close(stored)
}

func (a *Analyzer) notifyStored(ctx, finished context.Context, run checkRun, stored chan struct{}) {
	wait := finished
	for range stored {
		if err := a.cfg.Clock.Sleep(wait, a.cfg.NotifyInterval); err != nil && ctx.Err() != nil {
			return
		}
		select {
		case <-stored:
		default:
		}
		a.onResultsStored(ctx, run.key, run.version)
		wait = ctx
	}
}

func signal(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (a *Analyzer) fetch(ctx context.Context, registry domain.Registry, pkg domain.Package) (domain.PackageMetadata, error) {
	select {
	case a.slots <- struct{}{}:
	case <-ctx.Done():
		return domain.PackageMetadata{}, fmt.Errorf("wait to fetch %s: %w", pkg.Name, ctx.Err())
	}
	defer func() { <-a.slots }()

	metadata, err := registry.FetchMetadata(ctx, pkg)
	if err != nil {
		return domain.PackageMetadata{}, fmt.Errorf("look up %s: %w", pkg.Name, err)
	}
	return metadata, nil
}

func (a *Analyzer) storeIfCurrent(run checkRun, results map[requirement]versionResult) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	state, ok := a.stateOfRun(run)
	if !ok {
		return false
	}
	for req, found := range results {
		state.versionResults[req] = found
		if found.err != nil {
			a.cfg.Logger.Debug("dependency not looked up", "uri", run.key, "package", req.pkg.Name, "requirement", req.text, "error", found.err)
		}
	}
	return true
}

func (a *Analyzer) dropRemovedIfCurrent(run checkRun) {
	a.mu.Lock()
	defer a.mu.Unlock()

	state, ok := a.stateOfRun(run)
	if !ok {
		return
	}
	present := map[requirement]bool{}
	for _, dep := range run.manifest.Dependencies {
		present[requirementOf(dep)] = true
	}
	maps.DeleteFunc(state.versionResults, func(req requirement, _ versionResult) bool { return !present[req] })
}

func constrainedPackages(manifest domain.Manifest) []domain.Package {
	seen := map[domain.Package]bool{}
	packages := []domain.Package{}
	for _, dep := range manifest.Dependencies {
		if dep.Spec.Kind == domain.SpecKindConstraint && !seen[dep.Spec.Package] {
			seen[dep.Spec.Package] = true
			packages = append(packages, dep.Spec.Package)
		}
	}
	return packages
}

func requirementOf(dep domain.Dependency) requirement {
	return requirement{pkg: dep.Spec.Package, text: dep.Spec.Requirement}
}

func versionResultsOf(run checkRun, pkg domain.Package, metadata domain.PackageMetadata, fetchErr error) map[requirement]versionResult {
	results := map[requirement]versionResult{}
	for _, dep := range run.manifest.Dependencies {
		if dep.Spec.Kind == domain.SpecKindConstraint && dep.Spec.Package == pkg {
			results[requirementOf(dep)] = versionResultOf(dep, metadata, fetchErr, run.language.Versions)
		}
	}
	return results
}

func versionResultOf(dep domain.Dependency, metadata domain.PackageMetadata, fetchErr error, versions domain.VersionScheme) versionResult {
	if fetchErr != nil {
		return versionResult{err: fetchErr}
	}
	latest, err := latestAvoidingDeprecated(versions, dep.Spec.Requirement, metadata)
	if err != nil {
		return versionResult{err: fmt.Errorf("latest versions of %s %s: %w", dep.Spec.Package.Name, dep.Spec.Requirement, err)}
	}
	return versionResult{latest: latest}
}

func latestAvoidingDeprecated(versions domain.VersionScheme, requirement string, metadata domain.PackageMetadata) (domain.LatestVersions, error) {
	all, err := versions.Latest(requirement, metadata.Versions)
	if err != nil {
		return domain.LatestVersions{}, fmt.Errorf("among all versions: %w", err)
	}
	if len(metadata.Deprecated) == 0 {
		return all, nil
	}
	kept := slices.DeleteFunc(slices.Clone(metadata.Versions), func(version string) bool {
		return slices.Contains(metadata.Deprecated, version)
	})
	preferred, err := versions.Latest(requirement, kept)
	if err != nil {
		return domain.LatestVersions{}, fmt.Errorf("among versions not deprecated: %w", err)
	}

	latest := domain.LatestVersions{
		Stable:                       preferred.Stable,
		Compatible:                   cmp.Or(preferred.Compatible, all.Compatible),
		SameMajor:                    cmp.Or(preferred.SameMajor, all.SameMajor),
		StableOutsideRequirement:     preferred.StableOutsideRequirement,
		Prerelease:                   preferred.Prerelease,
		PrereleaseOutsideRequirement: preferred.PrereleaseOutsideRequirement,
	}
	if preferred.Stable == "" {
		latest.Stable, latest.StableOutsideRequirement = all.Stable, all.StableOutsideRequirement
		latest.Prerelease, latest.PrereleaseOutsideRequirement = all.Prerelease, all.PrereleaseOutsideRequirement
	}
	return latest, nil
}

func versionCheckOf(dep domain.Dependency, found versionResult, versions domain.VersionScheme) VersionCheck {
	versionRange, editable := writtenVersion(dep, versions)
	return VersionCheck{Dependency: dep, Latest: found.latest, Err: found.err, VersionRange: versionRange, VersionEditable: editable}
}

func writtenVersion(dep domain.Dependency, versions domain.VersionScheme) (domain.ByteRange, bool) {
	written := dep.RequirementRange
	if written.End-written.Start != len(dep.Spec.Requirement) {
		return domain.ByteRange{}, false
	}
	span, ok := versions.VersionSpan(dep.Spec.Requirement)
	if !ok {
		return domain.ByteRange{}, false
	}
	return domain.ByteRange{Start: written.Start + span.Start, End: written.Start + span.End}, true
}
