package javascript

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/lockfile"
)

func readPackageLock(_ context.Context, source domain.Source) ([]lockfile.Install, error) {
	var lock *packageLock
	if err := json.Unmarshal([]byte(source.Text), &lock); err != nil {
		return nil, fmt.Errorf("decode package-lock: %w", err)
	}
	if lock == nil {
		return nil, errNullLockfile
	}
	if lock.Packages != nil {
		return packageInstalls(lock.Packages), nil
	}
	return dependencyInstalls(lock.Dependencies, true), nil
}

func packageInstalls(packages map[string]packageLockEntry) []lockfile.Install {
	installs := []lockfile.Install{}
	for path, entry := range packages {
		folder, topLevel, ok := installFolder(path)
		if !ok || entry.Link || !fromRegistry(entry.Resolved, entry.Version) {
			continue
		}
		installs = append(installs, lockfile.Install{
			Name:         cmp.Or(entry.Name, folder),
			Version:      entry.Version,
			TopLevelName: topLevelName(folder, topLevel),
		})
	}
	return installs
}

func installFolder(path string) (folder string, topLevel, ok bool) {
	at := strings.LastIndex(path, installDirPrefix)
	if at < 0 || (at > 0 && path[at-1] != '/') {
		return "", false, false
	}
	folder = path[at+len(installDirPrefix):]
	return folder, at == 0, folder != ""
}

func dependencyInstalls(dependencies map[string]packageLockDependency, topLevel bool) []lockfile.Install {
	installs := []lockfile.Install{}
	for folder, dep := range dependencies {
		installs = append(installs, dependencyInstalls(dep.Dependencies, false)...)
		name, version, ok := aliasTarget(folder, dep.Version)
		if !ok || !fromRegistry(dep.Resolved, version) {
			continue
		}
		installs = append(installs, lockfile.Install{Name: name, Version: version, TopLevelName: topLevelName(folder, topLevel)})
	}
	return installs
}

func aliasTarget(folder, version string) (name, targetVersion string, ok bool) {
	target, aliased := strings.CutPrefix(version, aliasPrefix)
	if !aliased {
		return folder, version, true
	}
	at := strings.LastIndex(target, versionMarker)
	if at <= 0 {
		return "", "", false
	}
	return target[:at], target[at+len(versionMarker):], true
}

func fromRegistry(resolved, version string) bool {
	remote := resolved == "" || strings.HasPrefix(resolved, httpsPrefix) || strings.HasPrefix(resolved, httpPrefix)
	return remote && lockedVersionPattern.MatchString(version)
}

func topLevelName(folder string, topLevel bool) string {
	if !topLevel {
		return ""
	}
	return folder
}
