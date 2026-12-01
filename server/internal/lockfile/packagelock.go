package lockfile

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// readPackageLock reads "packages" of lock-file versions 2 and 3, or the nested "dependencies" of version 1,
// as npm does.
func readPackageLock(_ context.Context, source domain.LockfileSource) ([]install, error) {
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

func packageInstalls(packages map[string]packageLockEntry) []install {
	installs := []install{}
	for path, entry := range packages {
		folder, topLevel, ok := installFolder(path)
		if !ok || entry.Link || !fromRegistry(entry.Resolved, entry.Version) {
			continue
		}
		installs = append(installs, install{
			folder:   folder,
			name:     cmp.Or(entry.Name, folder),
			version:  entry.Version,
			topLevel: topLevel,
		})
	}
	return installs
}

// installFolder takes the folder from a path in "packages": node_modules/a/node_modules/@scope/b gives
// @scope/b. A path outside node_modules is not an install.
func installFolder(path string) (folder string, topLevel, ok bool) {
	at := strings.LastIndex(path, installDir)
	if at < 0 || (at > 0 && path[at-1] != '/') {
		return "", false, false
	}
	folder = path[at+len(installDir):]
	return folder, at == 0, folder != ""
}

func dependencyInstalls(dependencies map[string]packageLockDependency, topLevel bool) []install {
	installs := []install{}
	for folder, dep := range dependencies {
		installs = append(installs, dependencyInstalls(dep.Dependencies, false)...)
		name, version, ok := aliasTarget(folder, dep.Version)
		if !ok || !fromRegistry(dep.Resolved, version) {
			continue
		}
		installs = append(installs, install{folder: folder, name: name, version: version, topLevel: topLevel})
	}
	return installs
}

// aliasTarget reads the package behind a version 1 alias such as npm:chalk@2.4.2.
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

// fromRegistry tells a registry install from one taken from git, a local path or a tarball. A registry
// install may have no resolved URL.
func fromRegistry(resolved, version string) bool {
	remote := resolved == "" || strings.HasPrefix(resolved, httpsPrefix) || strings.HasPrefix(resolved, httpPrefix)
	return remote && versionStartPattern.MatchString(version)
}
