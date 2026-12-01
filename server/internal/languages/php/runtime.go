package php

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/cache"
)

func NewRuntimeResolver(php Probe) *RuntimeResolver {
	versions := cache.DefaultConfig()
	versions.TTL = phpVersionTTL
	return &RuntimeResolver{php: php, versions: cache.New[string](versions)}
}

func (r *RuntimeResolver) Runtimes(ctx context.Context, manifest domain.Manifest) []domain.RuntimeVersion {
	requiresPHP := slices.ContainsFunc(manifest.Dependencies, func(dep domain.Dependency) bool {
		return dep.Spec.Kind == domain.SpecKindPlatform && dep.Spec.Package == Runtime
	})
	if !requiresPHP {
		return []domain.RuntimeVersion{}
	}
	if version := manifest.PlatformVersions[Runtime.Name]; version != "" {
		return []domain.RuntimeVersion{{PackageVersion: domain.PackageVersion{Package: Runtime, Version: version}, Origin: platformOrigin}}
	}

	reported, err := r.versions.GetOrFetch(ctx, Runtime.Name, r.php.Version)
	if err != nil {
		return []domain.RuntimeVersion{{PackageVersion: domain.PackageVersion{Package: Runtime}, Err: fmt.Errorf("PHP version: %w", err)}}
	}
	release := reported
	if i := strings.IndexAny(reported, phpVersionSeparators); i >= 0 {
		release = reported[:i]
	}
	origin := localPHPOrigin
	if release != reported {
		origin += ", " + reported
	}
	return []domain.RuntimeVersion{{PackageVersion: domain.PackageVersion{Package: Runtime, Version: release}, Origin: origin}}
}

func (p LocalBinary) Version(ctx context.Context) (string, error) {
	path, err := exec.LookPath(phpCommand)
	if err != nil {
		return "", fmt.Errorf("find %s: %w: %w", phpCommand, domain.ErrNotFound, err)
	}
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, phpArgs...)
	cmd.WaitDelay = phpWaitDelay
	out, err := cmd.Output()
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "", fmt.Errorf("run %s: %w: no answer within %s", path, domain.ErrTimeout, p.Timeout)
	case err != nil:
		return "", fmt.Errorf("run %s: %w", path, err)
	}
	version := strings.TrimSpace(string(out))
	if !phpVersionPattern.MatchString(version) {
		return "", fmt.Errorf("run %s: %w: version %q", path, domain.ErrParse, version)
	}
	return version, nil
}
