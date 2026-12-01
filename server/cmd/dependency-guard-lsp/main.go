package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/document"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/lsp"
	"github.com/Seregams/zed-dependency-guard/server/internal/languages/javascript"
	"github.com/Seregams/zed-dependency-guard/server/internal/languages/php"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/clock"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/vulndb/osv"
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
	vulnerabilities := osv.New(osv.DefaultConfig(client, map[domain.Ecosystem]string{
		javascript.Ecosystem: osv.EcosystemNPM,
		php.Ecosystem:        osv.EcosystemPackagist,
	}))
	languages := []domain.Language{
		javascript.New(client, vulnerabilities),
		php.New(client, vulnerabilities),
	}

	server := lsp.New(lsp.Config{
		Version:   version,
		Logger:    logger,
		Documents: document.NewStore(),
		Analysis:  analysis.DefaultConfig(logger, languages),
		Clock:     clock.System{},
	})
	code, err := server.Run(ctx, lsp.StdioStream(os.Stdin, os.Stdout))
	stop()
	if err != nil {
		logger.Error("language server stopped", "error", err)
	}
	os.Exit(code)
}
