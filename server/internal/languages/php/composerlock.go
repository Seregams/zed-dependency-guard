package php

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/lockfile"
)

func ParseComposerLock(_ context.Context, source domain.Source) (domain.InstalledPackages, error) {
	installs, err := readComposerLock(source.Text)
	if err != nil {
		return domain.InstalledPackages{}, fmt.Errorf("parse %s: %w: %w", source.Path, domain.ErrParse, err)
	}
	return lockfile.InstalledPackages(Ecosystem, installs), nil
}

func readComposerLock(text string) ([]lockfile.Install, error) {
	var lock *composerLock
	if err := json.Unmarshal([]byte(text), &lock); err != nil {
		return nil, fmt.Errorf("decode composer.lock: %w", err)
	}
	if lock == nil {
		return nil, errNullLockfile
	}

	installs := []lockfile.Install{}
	for _, entry := range slices.Concat(lock.Packages, lock.PackagesDev) {
		if entry.Name == "" {
			return nil, errUnnamedPackage
		}
		if entry.Dist.Type == pathDistType || !isRelease(entry.Version) {
			continue
		}
		installs = append(installs, lockfile.Install{Name: strings.ToLower(entry.Name), Version: trimVersionPrefix(entry.Version)})
	}
	return installs, nil
}

func isRelease(version string) bool {
	return releaseStartPattern.MatchString(version) && !strings.HasSuffix(strings.ToLower(version), devSuffix)
}
