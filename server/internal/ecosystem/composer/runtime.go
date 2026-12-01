package composer

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func NewRuntimeResolver(php PHPProbe) *RuntimeResolver {
	versions := cache.DefaultConfig()
	versions.TTL = phpVersionTTL
	return &RuntimeResolver{php: php, versions: cache.New[string](versions)}
}

// Runtimes takes the PHP version from config.platform.php, as Composer does, or else from php on PATH, cut at
// the first ~, + or - like Composer: 8.1.2-1ubuntu2 reads 8.1.2.
func (r *RuntimeResolver) Runtimes(ctx context.Context, manifest domain.Manifest) []domain.RuntimeVersion {
	requiresPHP := slices.ContainsFunc(manifest.Dependencies, func(dep domain.Dependency) bool {
		return dep.Spec.Kind == domain.SpecKindPlatform && dep.Spec.Package == PHP
	})
	if !requiresPHP {
		return []domain.RuntimeVersion{}
	}
	if version := manifest.PlatformVersions[PHP.Name]; version != "" {
		return []domain.RuntimeVersion{{PackageVersion: domain.PackageVersion{Package: PHP, Version: version}, Origin: platformOrigin}}
	}

	reported, err := r.versions.GetOrFetch(ctx, PHP.Name, r.php.Version)
	if err != nil {
		return []domain.RuntimeVersion{{PackageVersion: domain.PackageVersion{Package: PHP}, Err: fmt.Errorf("PHP version: %w", err)}}
	}
	release := reported
	if i := strings.IndexAny(reported, phpVersionSeparators); i >= 0 {
		release = reported[:i]
	}
	origin := localPHPOrigin
	if release != reported {
		origin += ", " + reported
	}
	return []domain.RuntimeVersion{{PackageVersion: domain.PackageVersion{Package: PHP, Version: release}, Origin: origin}}
}

// Version runs php from PATH without php.ini and returns PHP_VERSION. A php found through a relative
// directory of PATH is not run.
func (p LocalPHP) Version(ctx context.Context) (string, error) {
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
