package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/document"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/composer"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/npm"
	"github.com/Seregams/zed-dependency-guard/server/internal/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/internal/lockfile"
	"github.com/Seregams/zed-dependency-guard/server/internal/lsp"
	"github.com/Seregams/zed-dependency-guard/server/internal/security/ghsa"
	"github.com/Seregams/zed-dependency-guard/server/internal/security/osv"
	"github.com/Seregams/zed-dependency-guard/server/internal/versioning"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	client := httpclient.New(httpclient.DefaultConfig(fmt.Sprintf(userAgentFormat, version), logger))
	npmRegistry := npm.NewRegistry(npm.RegistryConfig{
		Client:   client,
		BaseURL:  npm.DefaultRegistryURL,
		PageURL:  npm.DefaultPageURL,
		Metadata: cache.New[domain.PackageMetadata](cache.DefaultConfig()),
		Details:  cache.New[domain.PackageDetails](cache.DefaultConfig()),
	})
	installedConfig := cache.DefaultConfig()
	installedConfig.MaxEntries = installedCacheEntries
	npmLockfiles := npm.NewLockfileResolver(
		lockfile.NewReader(lockfile.NewParser(npm.Ecosystem), cache.New[domain.InstalledPackages](installedConfig)),
	)
	composerLockfiles := composer.NewLockfileResolver(
		lockfile.NewReader(lockfile.NewParser(composer.Ecosystem), cache.New[domain.InstalledPackages](installedConfig)),
	)
	vulnerabilities := osv.New(osv.DefaultConfig(client, map[domain.Ecosystem]string{
		npm.Ecosystem:      osv.EcosystemNPM,
		composer.Ecosystem: osv.EcosystemPackagist,
	}))
	composerVersions := versioning.Composer()
	phpAdvisories := ghsa.New(ghsa.DefaultConfig(client,
		map[domain.Package]string{composer.PHP: composer.PHPAdvisoryRepository},
		map[domain.Ecosystem]domain.VersionScheme{composer.Ecosystem: composerVersions},
	))

	server := lsp.New(lsp.Config{
		Version:   version,
		Logger:    logger,
		Documents: document.NewStore(),
		Analysis: analysis.DefaultConfig(logger, []analysis.Ecosystem{
			{
				Parser:          npm.ManifestParser{},
				Registry:        npmRegistry,
				Versions:        versioning.NPM(),
				Lockfiles:       npmLockfiles,
				Vulnerabilities: vulnerabilities,
			},
			{
				Parser:          composer.ManifestParser{},
				Registry:        composer.NewRegistry(composer.DefaultRegistryConfig(client)),
				Versions:        composerVersions,
				Lockfiles:       composerLockfiles,
				Vulnerabilities: composer.NewVulnerabilitySource(vulnerabilities, phpAdvisories),
				Runtimes:        composer.NewRuntimeResolver(composer.LocalPHP{Timeout: composer.DefaultPHPTimeout}),
			},
		}),
		Clock: lsp.SystemClock{},
	})
	code, err := server.Run(ctx, lsp.StdioStream(os.Stdin, os.Stdout))
	stop()
	if err != nil {
		logger.Error("language server stopped", "error", err)
	}
	os.Exit(code)
}
