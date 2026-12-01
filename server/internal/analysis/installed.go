package analysis

import (
	"errors"
	"path/filepath"
	"slices"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// Installed tells what the lock-file installs for dep by the last stored resolution. It reports false before
// any resolution and when the lock-file could not be read.
func (a *Analyzer) Installed(key string, dep domain.Dependency) (Installation, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	state, ok := a.documents[key]
	if !ok || !state.resolved || state.install.err != nil {
		return Installation{}, false
	}
	resolution := state.install.resolution
	installed := Installation{Status: resolution.Status, Lockfiles: slices.Clone(resolution.Lockfiles)}
	if resolution.Status == domain.LockfileStatusFound && dep.Spec.Package.Name != "" {
		installed.Version = installedVersion(dep, resolution.Installed, state.snapshot.ecosystem.Versions)
	}
	return installed, true
}

func (a *Analyzer) DocumentsReading(path string) []string {
	name := filepath.Base(path)
	a.mu.RLock()
	defer a.mu.RUnlock()

	keys := []string{}
	for key, state := range a.documents {
		if slices.Contains(state.snapshot.ecosystem.Lockfiles.LockfileNames(), name) {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}

func (a *Analyzer) LockfileNames() []string {
	names := []string{}
	for _, ecosystem := range a.cfg.Ecosystems {
		names = append(names, ecosystem.Lockfiles.LockfileNames()...)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// installedVersion is the top-level version where the lock-file records one, otherwise the newest installed
// version the requirement allows, or the only one.
func installedVersion(dep domain.Dependency, installed domain.InstalledPackages, versions domain.VersionScheme) string {
	if len(installed.TopLevel) > 0 {
		for _, top := range installed.TopLevel {
			if top.DependencyName == dep.Name && top.Package == dep.Spec.Package {
				return top.Version
			}
		}
		return ""
	}

	candidates := []string{}
	for _, pv := range installed.All {
		if pv.Package == dep.Spec.Package {
			candidates = append(candidates, pv.Version)
		}
	}
	if latest, err := versions.Latest(dep.Spec.Requirement, candidates); err == nil && latest.Compatible != "" {
		return latest.Compatible
	}
	if len(candidates) == 1 {
		return candidates[0]
	}
	return ""
}

func (s *documentState) resolvedVersion(dep domain.Dependency) (string, bool) {
	if !s.resolved || s.install.err != nil {
		return "", false
	}
	return installedVersion(dep, s.install.resolution.Installed, s.snapshot.ecosystem.Versions), true
}

func (a *Analyzer) storeResolutionIfCurrent(run lookupRun, found installation) {
	a.mu.Lock()
	defer a.mu.Unlock()

	state, ok := a.stateOfRun(run)
	if !ok {
		return
	}
	if !state.resolved || !state.install.sameOutcome(found) {
		a.logResolution(run.key, found)
	}
	state.install, state.resolved = found, true
}

func (i installation) sameOutcome(other installation) bool {
	if (i.err == nil) != (other.err == nil) || (i.err != nil && i.err.Error() != other.err.Error()) {
		return false
	}
	return i.resolution.Status == other.resolution.Status && slices.Equal(i.resolution.Lockfiles, other.resolution.Lockfiles)
}

func (a *Analyzer) logResolution(key string, found installation) {
	resolution := found.resolution
	switch {
	case errors.Is(found.err, errors.ErrUnsupported):
		a.cfg.Logger.Info("lock-file format not supported", "uri", key, "error", found.err)
	case found.err != nil:
		a.cfg.Logger.Warn("lock-file not read", "uri", key, "error", found.err)
	case resolution.Status == domain.LockfileStatusAmbiguous:
		a.cfg.Logger.Info("lock-file not chosen: several are present and the manifest names no package manager",
			"uri", key, "lockfiles", resolution.Lockfiles)
	default:
		a.cfg.Logger.Debug("lock-file resolved", "uri", key, "status", resolution.Status, "lockfiles", resolution.Lockfiles,
			"packages", len(resolution.Installed.All))
	}
}
