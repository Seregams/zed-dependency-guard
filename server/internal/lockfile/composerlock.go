package lockfile

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// readComposerLock leaves out path packages and branches: neither is a registry release. Names are
// lowercased, as Composer compares them.
func readComposerLock(_ context.Context, source domain.LockfileSource) ([]install, error) {
	var lock *composerLock
	if err := json.Unmarshal([]byte(source.Text), &lock); err != nil {
		return nil, fmt.Errorf("decode composer.lock: %w", err)
	}
	if lock == nil {
		return nil, errNullLockfile
	}

	installs := []install{}
	for _, entry := range slices.Concat(lock.Packages, lock.PackagesDev) {
		if entry.Name == "" {
			return nil, errUnnamedComposerPackage
		}
		if entry.Dist.Type == composerPathDist || !isComposerRelease(entry.Version) {
			continue
		}
		installs = append(installs, install{name: strings.ToLower(entry.Name), version: entry.Version})
	}
	return installs, nil
}

func isComposerRelease(version string) bool {
	return composerReleaseStartPattern.MatchString(version) && !strings.HasSuffix(strings.ToLower(version), composerDevSuffix)
}
