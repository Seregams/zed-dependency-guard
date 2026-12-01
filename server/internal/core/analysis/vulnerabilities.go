package analysis

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func (a *Analyzer) VulnerableDependencies(key string, version int32) ([]VulnerableDependency, bool) {
	found, ok := a.VulnerableDependenciesWithIgnored(key, version)
	return slices.DeleteFunc(found, func(dep VulnerableDependency) bool { return len(dep.Vulnerabilities) == 0 }), ok
}

func (a *Analyzer) VulnerableDependenciesWithIgnored(key string, version int32) ([]VulnerableDependency, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	state, ok := a.stateAt(key, version)
	if !ok {
		return []VulnerableDependency{}, false
	}
	if !a.settings.CheckVulnerabilities {
		return []VulnerableDependency{}, true
	}
	vulnerable := []VulnerableDependency{}
	for _, dep := range state.snapshot.manifest.Dependencies {
		checked, ok := state.vulnerable[requirementOf(dep)]
		if !ok {
			continue
		}
		versionRange, editable := domain.ByteRange{}, false
		if dep.Spec.Kind != domain.SpecKindPlatform {
			installed, resolved := state.resolvedVersion(dep)
			if dep.Spec.Kind != domain.SpecKindConstraint || !resolved || installed != checked.installed {
				continue
			}
			versionRange, editable = writtenVersion(dep, state.snapshot.language.Versions)
		}
		vulnerable = append(vulnerable, VulnerableDependency{
			Dependency:         dep,
			Installed:          checked.installed,
			Origin:             checked.origin,
			Vulnerabilities:    checked.vulnerabilities,
			Ignored:            checked.ignored,
			NearestSafeVersion: checked.nearestSafe,
			VersionRange:       versionRange,
			VersionEditable:    editable,
		})
	}
	return vulnerable, true
}

func (a *Analyzer) checkVulnerabilities(ctx context.Context, run checkRun, resolution domain.Resolution) bool {
	installed := installedRequirements(run, resolution)
	origins := map[requirement]string{}
	vulnerable := map[requirement]vulnerableVersion{}
	unchecked := map[requirement]uncheckedVersion{}
	for req, runtime := range a.runtimeRequirements(ctx, run) {
		if runtime.Err != nil {
			unchecked[req] = uncheckedVersion{err: fmt.Errorf("%w: %w", ErrRuntimeVersion, runtime.Err)}
			continue
		}
		installed[req], origins[req] = runtime.PackageVersion, runtime.Origin
	}
	ignores := activeIgnores(run.settings.IgnoredVulnerabilities, a.cfg.Clock.Now())
	if len(installed) > 0 {
		packages := slices.Compact(slices.SortedFunc(maps.Values(installed), comparePackageVersions))
		reports, err := run.language.Vulnerabilities.FetchVulnerabilities(ctx, packages)
		if err != nil {
			a.cfg.Logger.Debug("vulnerabilities not checked", "uri", run.key, "error", err)
			for req, pv := range installed {
				unchecked[req] = uncheckedVersion{installed: pv.Version, err: err}
			}
			a.storeUncheckedIfCurrent(run, unchecked)
			return false
		}
		for req, pv := range installed {
			report := reports[pv]
			if report.Err != nil {
				a.cfg.Logger.Debug("dependency not checked for vulnerabilities", "uri", run.key, "package", pv.Package.Name, "error", report.Err)
				unchecked[req] = uncheckedVersion{installed: pv.Version, err: report.Err}
				continue
			}
			counted, ignored := splitIgnored(report.Vulnerabilities, ignores)
			if len(counted) > 0 || len(ignored) > 0 {
				vulnerable[req] = vulnerableVersion{installed: pv.Version, origin: origins[req], vulnerabilities: counted, ignored: ignored}
			}
		}
		for req, version := range a.nearestSafeVersions(ctx, run, vulnerable, ignores) {
			checked := vulnerable[req]
			checked.nearestSafe = version
			vulnerable[req] = checked
		}
	}
	return a.storeVulnerableIfCurrent(run, vulnerable, unchecked)
}

func (a *Analyzer) VulnerabilityCheckError(key string, version int32, dep domain.Dependency) error {
	a.mu.RLock()
	defer a.mu.RUnlock()

	state, ok := a.stateAt(key, version)
	if !ok || !a.settings.CheckVulnerabilities {
		return nil
	}
	failed, unchecked := state.unchecked[requirementOf(dep)]
	if !unchecked {
		return nil
	}
	if dep.Spec.Kind == domain.SpecKindPlatform {
		return failed.err
	}
	if installed, resolved := state.resolvedVersion(dep); !resolved || installed != failed.installed {
		return nil
	}
	return failed.err
}

func (a *Analyzer) runtimeRequirements(ctx context.Context, run checkRun) map[requirement]domain.RuntimeVersion {
	found := map[requirement]domain.RuntimeVersion{}
	if run.language.Runtimes == nil {
		return found
	}
	for _, runtime := range run.language.Runtimes.Runtimes(ctx, run.manifest) {
		if runtime.Err != nil {
			a.cfg.Logger.Debug("runtime version not found", "uri", run.key, "runtime", runtime.Package.Name, "error", runtime.Err)
		}
		for _, dep := range run.manifest.Dependencies {
			if dep.Spec.Kind == domain.SpecKindPlatform && dep.Spec.Package == runtime.Package {
				found[requirementOf(dep)] = runtime
			}
		}
	}
	return found
}

func installedRequirements(run checkRun, resolution domain.Resolution) map[requirement]domain.PackageVersion {
	installed := map[requirement]domain.PackageVersion{}
	if resolution.Status != domain.LockfileStatusFound {
		return installed
	}
	for _, dep := range run.manifest.Dependencies {
		if dep.Spec.Kind != domain.SpecKindConstraint {
			continue
		}
		if version := installedVersion(dep, resolution.Installed, run.language.Versions); version != "" {
			installed[requirementOf(dep)] = domain.PackageVersion{Package: dep.Spec.Package, Version: version}
		}
	}
	return installed
}

func (a *Analyzer) nearestSafeVersions(
	ctx context.Context, run checkRun, vulnerable map[requirement]vulnerableVersion, ignores []VulnerabilityIgnore,
) map[requirement]string {
	metadata := map[requirement]domain.PackageMetadata{}
	considered := map[requirement][]domain.Vulnerability{}
	for req, checked := range vulnerable {
		if len(checked.vulnerabilities) == 0 {
			continue
		}
		found, err := a.fetch(ctx, run.language.Registry, req.pkg)
		if err != nil {
			a.cfg.Logger.Debug("no nearest unaffected version", "uri", run.key, "package", req.pkg.Name, "error", err)
			continue
		}
		metadata[req], considered[req] = found, checked.vulnerabilities
	}

	nearest := map[requirement]string{}
	for range maxNearestChecks {
		candidates := map[requirement]domain.PackageVersion{}
		for req, vulns := range considered {
			version, err := NearestSafeVersion(run.language.Versions, vulnerable[req].installed, req.text, metadata[req], vulns)
			if err != nil {
				a.cfg.Logger.Debug("no nearest unaffected version", "uri", run.key, "package", req.pkg.Name, "error", err)
			}
			if version != "" {
				candidates[req] = domain.PackageVersion{Package: req.pkg, Version: version}
			}
		}
		if len(candidates) == 0 {
			break
		}
		reports, err := run.language.Vulnerabilities.FetchVulnerabilities(ctx, slices.Collect(maps.Values(candidates)))
		if err != nil {
			a.cfg.Logger.Debug("nearest unaffected versions not checked", "uri", run.key, "error", err)
			break
		}
		var confirmed map[requirement]string
		confirmed, considered = a.confirmCandidates(run, candidates, reports, considered, ignores)
		maps.Copy(nearest, confirmed)
	}
	return nearest
}

func (a *Analyzer) confirmCandidates(
	run checkRun,
	candidates map[requirement]domain.PackageVersion,
	reports map[domain.PackageVersion]domain.VulnerabilityReport,
	considered map[requirement][]domain.Vulnerability,
	ignores []VulnerabilityIgnore,
) (map[requirement]string, map[requirement][]domain.Vulnerability) {
	confirmed := map[requirement]string{}
	next := map[requirement][]domain.Vulnerability{}
	for req, candidate := range candidates {
		report := reports[candidate]
		counted, _ := splitIgnored(report.Vulnerabilities, ignores)
		switch {
		case report.Err != nil:
			a.cfg.Logger.Debug("nearest unaffected version not checked", "uri", run.key, "package", req.pkg.Name, "error", report.Err)
		case len(counted) == 0:
			confirmed[req] = candidate.Version
		default:
			next[req] = slices.Concat(considered[req], counted)
		}
	}
	return confirmed, next
}

func activeIgnores(ignores []VulnerabilityIgnore, now time.Time) []VulnerabilityIgnore {
	return slices.DeleteFunc(slices.Clone(ignores), func(ignore VulnerabilityIgnore) bool {
		return !ignore.Expires.IsZero() && !now.Before(ignore.Expires)
	})
}

func splitIgnored(vulns []domain.Vulnerability, ignores []VulnerabilityIgnore) ([]domain.Vulnerability, []IgnoredVulnerability) {
	counted, ignored := []domain.Vulnerability{}, []IgnoredVulnerability{}
	for _, vuln := range vulns {
		i := slices.IndexFunc(ignores, func(ignore VulnerabilityIgnore) bool { return knownAs(vuln, ignore.ID) })
		if i < 0 {
			counted = append(counted, vuln)
			continue
		}
		ignored = append(ignored, IgnoredVulnerability{Vulnerability: vuln, IgnoredAs: ignores[i].ID})
	}
	return counted, ignored
}

func knownAs(vuln domain.Vulnerability, id string) bool {
	return strings.EqualFold(vuln.ID, id) || slices.ContainsFunc(vuln.Aliases, func(alias string) bool { return strings.EqualFold(alias, id) })
}

func (a *Analyzer) storeVulnerableIfCurrent(run checkRun, vulnerable map[requirement]vulnerableVersion, unchecked map[requirement]uncheckedVersion) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	state, ok := a.stateOfRun(run)
	if !ok {
		return false
	}
	state.vulnerable, state.unchecked = vulnerable, unchecked
	return true
}

func (a *Analyzer) storeUncheckedIfCurrent(run checkRun, unchecked map[requirement]uncheckedVersion) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if state, ok := a.stateOfRun(run); ok {
		state.unchecked = unchecked
	}
}

func comparePackageVersions(a, b domain.PackageVersion) int {
	return cmp.Or(
		strings.Compare(string(a.Package.Ecosystem), string(b.Package.Ecosystem)),
		strings.Compare(a.Package.Name, b.Package.Name),
		strings.Compare(a.Version, b.Version),
	)
}
