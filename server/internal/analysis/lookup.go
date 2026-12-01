package analysis

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// lookUp waits for Debounce, then fetches every constrained package and resolves the lock-file in parallel,
// storing each answer as it arrives unless a newer analysis has started.
func (a *Analyzer) lookUp(ctx context.Context, run lookupRun) {
	if err := a.cfg.Clock.Sleep(ctx, a.cfg.Debounce); err != nil {
		return
	}

	stored := make(chan struct{}, 1)
	finished, finish := context.WithCancel(ctx)
	defer finish()
	go a.notifyStored(ctx, finished, run, stored)

	var wg sync.WaitGroup
	wg.Go(func() {
		resolution, err := run.ecosystem.Lockfiles.Resolve(ctx, run.manifest)
		a.storeResolutionIfCurrent(run, installation{resolution: resolution, err: err})
		if err == nil && run.settings.CheckVulnerabilities && a.checkVulnerabilities(ctx, run, resolution) {
			signal(stored)
		}
	})
	for _, pkg := range constrainedPackages(run.manifest) {
		wg.Go(func() {
			metadata, err := a.fetch(ctx, run.ecosystem.Registry, pkg)
			if a.storeIfCurrent(run, outcomesOf(run, pkg, metadata, err)) {
				signal(stored)
			}
		})
	}
	wg.Wait()
	a.dropRemovedIfCurrent(run)
	finish()
	close(stored)
}

// notifyStored calls onLookedUp after stores, at least NotifyInterval apart: Zed drops hints when a refresh
// overlaps the one before it (D-028). Only the first call comes sooner, when the run ends.
func (a *Analyzer) notifyStored(ctx, finished context.Context, run lookupRun, stored chan struct{}) {
	wait := finished
	for range stored {
		if err := a.cfg.Clock.Sleep(wait, a.cfg.NotifyInterval); err != nil && ctx.Err() != nil {
			return
		}
		select {
		case <-stored:
		default:
		}
		a.onLookedUp(ctx, run.key, run.version)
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

func (a *Analyzer) storeIfCurrent(run lookupRun, outcomes map[requirement]outcome) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	state, ok := a.stateOfRun(run)
	if !ok {
		return false
	}
	for req, found := range outcomes {
		state.known[req] = found
		if found.err != nil {
			a.cfg.Logger.Debug("dependency not looked up", "uri", run.key, "package", req.pkg.Name, "requirement", req.text, "error", found.err)
		}
	}
	return true
}

func (a *Analyzer) dropRemovedIfCurrent(run lookupRun) {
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
	maps.DeleteFunc(state.known, func(req requirement, _ outcome) bool { return !present[req] })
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

func outcomesOf(run lookupRun, pkg domain.Package, metadata domain.PackageMetadata, fetchErr error) map[requirement]outcome {
	outcomes := map[requirement]outcome{}
	for _, dep := range run.manifest.Dependencies {
		if dep.Spec.Kind == domain.SpecKindConstraint && dep.Spec.Package == pkg {
			outcomes[requirementOf(dep)] = outcomeOf(dep, metadata, fetchErr, run.ecosystem.Versions)
		}
	}
	return outcomes
}

func outcomeOf(dep domain.Dependency, metadata domain.PackageMetadata, fetchErr error, versions domain.VersionScheme) outcome {
	if fetchErr != nil {
		return outcome{err: fetchErr}
	}
	latest, err := latestAvoidingDeprecated(versions, dep.Spec.Requirement, metadata)
	if err != nil {
		return outcome{err: fmt.Errorf("latest versions of %s %s: %w", dep.Spec.Package.Name, dep.Spec.Requirement, err)}
	}
	return outcome{latest: latest}
}

// latestAvoidingDeprecated picks each version as npm does: the newest one not deprecated, or the newest
// deprecated one when every candidate is.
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
		Stable:            preferred.Stable,
		Compatible:        cmp.Or(preferred.Compatible, all.Compatible),
		SameMajor:         cmp.Or(preferred.SameMajor, all.SameMajor),
		StableIsNewer:     preferred.StableIsNewer,
		Prerelease:        preferred.Prerelease,
		PrereleaseIsNewer: preferred.PrereleaseIsNewer,
	}
	if preferred.Stable == "" {
		latest.Stable, latest.StableIsNewer = all.Stable, all.StableIsNewer
		latest.Prerelease, latest.PrereleaseIsNewer = all.Prerelease, all.PrereleaseIsNewer
	}
	return latest, nil
}

func lookupOf(dep domain.Dependency, found outcome, versions domain.VersionScheme) Lookup {
	versionRange, editable := writtenVersion(dep, versions)
	return Lookup{Dependency: dep, Latest: found.latest, Err: found.err, VersionRange: versionRange, VersionEditable: editable}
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
