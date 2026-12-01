package analysis

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// Exposures lists the dependencies of exactly this version whose installed version the last check found
// vulnerable, ignored vulnerabilities aside. A dependency whose installed version changed since the check is
// left out. A platform requirement is never editable: raising it does not upgrade the runtime.
func (a *Analyzer) Exposures(key string, version int32) ([]Exposure, bool) {
	found, ok := a.Findings(key, version)
	return slices.DeleteFunc(found, func(e Exposure) bool { return len(e.Vulnerabilities) == 0 }), ok
}

// Findings lists what Exposures lists and the dependencies with only ignored vulnerabilities.
func (a *Analyzer) Findings(key string, version int32) ([]Exposure, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	state, ok := a.stateAt(key, version)
	if !ok {
		return []Exposure{}, false
	}
	if !a.settings.CheckVulnerabilities {
		return []Exposure{}, true
	}
	exposures := []Exposure{}
	for _, dep := range state.snapshot.manifest.Dependencies {
		e, ok := state.exposures[requirementOf(dep)]
		if !ok {
			continue
		}
		versionRange, editable := domain.ByteRange{}, false
		if dep.Spec.Kind != domain.SpecKindPlatform {
			installed, resolved := state.resolvedVersion(dep)
			if dep.Spec.Kind != domain.SpecKindConstraint || !resolved || installed != e.installed {
				continue
			}
			versionRange, editable = writtenVersion(dep, state.snapshot.ecosystem.Versions)
		}
		exposures = append(exposures, Exposure{
			Dependency:        dep,
			Installed:         e.installed,
			Origin:            e.origin,
			Vulnerabilities:   e.vulnerabilities,
			Ignored:           e.ignored,
			NearestUnaffected: e.nearest,
			VersionRange:      versionRange,
			VersionEditable:   editable,
		})
	}
	return exposures, true
}

// checkVulnerabilities checks the installed version of every constrained dependency and of each runtime a
// platform requirement names, and stores the vulnerable ones with their nearest unaffected version. It
// reports whether it stored. A failed check keeps the previous result and stores why it failed.
func (a *Analyzer) checkVulnerabilities(ctx context.Context, run lookupRun, resolution domain.Resolution) bool {
	installed := installedRequirements(run, resolution)
	origins := map[requirement]string{}
	exposures := map[requirement]exposure{}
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
		reports, err := run.ecosystem.Vulnerabilities.FetchVulnerabilities(ctx, packages)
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
				exposures[req] = exposure{installed: pv.Version, origin: origins[req], vulnerabilities: counted, ignored: ignored}
			}
		}
		for req, version := range a.nearestUnaffected(ctx, run, exposures, ignores) {
			e := exposures[req]
			e.nearest = version
			exposures[req] = e
		}
	}
	return a.storeExposuresIfCurrent(run, exposures, unchecked)
}

// VulnerabilityCheckError tells why the last check could not check the installed version of dep; nil when it
// was checked or is no longer installed.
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

func (a *Analyzer) runtimeRequirements(ctx context.Context, run lookupRun) map[requirement]domain.RuntimeVersion {
	found := map[requirement]domain.RuntimeVersion{}
	if run.ecosystem.Runtimes == nil {
		return found
	}
	for _, runtime := range run.ecosystem.Runtimes.Runtimes(ctx, run.manifest) {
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

func installedRequirements(run lookupRun, resolution domain.Resolution) map[requirement]domain.PackageVersion {
	installed := map[requirement]domain.PackageVersion{}
	if resolution.Status != domain.LockfileStatusFound {
		return installed
	}
	for _, dep := range run.manifest.Dependencies {
		if dep.Spec.Kind != domain.SpecKindConstraint {
			continue
		}
		if version := installedVersion(dep, resolution.Installed, run.ecosystem.Versions); version != "" {
			installed[requirementOf(dep)] = domain.PackageVersion{Package: dep.Spec.Package, Version: version}
		}
	}
	return installed
}

// nearestUnaffected confirms each candidate with the vulnerability source and passes over one with
// vulnerabilities of its own, for at most maxNearestChecks rounds.
func (a *Analyzer) nearestUnaffected(
	ctx context.Context, run lookupRun, exposures map[requirement]exposure, ignores []VulnerabilityIgnore,
) map[requirement]string {
	metadata := map[requirement]domain.PackageMetadata{}
	considered := map[requirement][]domain.Vulnerability{}
	for req, e := range exposures {
		if len(e.vulnerabilities) == 0 {
			continue
		}
		found, err := a.fetch(ctx, run.ecosystem.Registry, req.pkg)
		if err != nil {
			a.cfg.Logger.Debug("no nearest unaffected version", "uri", run.key, "package", req.pkg.Name, "error", err)
			continue
		}
		metadata[req], considered[req] = found, e.vulnerabilities
	}

	nearest := map[requirement]string{}
	for range maxNearestChecks {
		candidates := map[requirement]domain.PackageVersion{}
		for req, vulns := range considered {
			version, err := NearestUnaffected(run.ecosystem.Versions, exposures[req].installed, req.text, metadata[req], vulns)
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
		reports, err := run.ecosystem.Vulnerabilities.FetchVulnerabilities(ctx, slices.Collect(maps.Values(candidates)))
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
	run lookupRun,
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

func (a *Analyzer) storeExposuresIfCurrent(run lookupRun, exposures map[requirement]exposure, unchecked map[requirement]uncheckedVersion) bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	state, ok := a.stateOfRun(run)
	if !ok {
		return false
	}
	state.exposures, state.unchecked = exposures, unchecked
	return true
}

func (a *Analyzer) storeUncheckedIfCurrent(run lookupRun, unchecked map[requirement]uncheckedVersion) {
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
