package lsp

import (
	"context"
	"strings"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/config"
)

// didChangeConfiguration applies the client's settings and analyzes the open documents again when they
// change. Settings that cannot be read keep their defaults, and the user is told once.
func (s *Server) didChangeConfiguration(ctx context.Context, req *jsonrpc2.Request) {
	params, ok := decodeNotification[configurationParams](s.logger, req)
	if !ok {
		return
	}
	settings, err := config.Parse(params.Settings)
	next := appliedSettings{settings: settings}
	if err != nil {
		next.problems = strings.ReplaceAll(err.Error(), "\n", "; ")
	}
	previous := s.swapSettings(next)

	if next.problems != "" && next.problems != previous.problems {
		s.logger.Warn("settings not applied", "error", err)
		s.showWarning(ctx, settingsProblemPrefix+next.problems)
	}
	if next.settings.Equal(previous.settings) {
		return
	}
	s.logger.Info("settings applied", "updates", settings.Updates, "vulnerabilities", settings.Vulnerabilities)
	s.analyzer.Configure(analysisSettings(settings))
	for _, doc := range s.documents.List() {
		s.analyze(ctx, protocol.DocumentURI(doc.URI), doc.Version, doc.Text)
	}
}

func (s *Server) showWarning(ctx context.Context, message string) {
	params := protocol.ShowMessageParams{Type: protocol.Warning, Message: message}
	if err := s.connection().Notify(ctx, methodShowMessage, params); err != nil {
		s.logger.Warn("show message", "error", err)
	}
}

func analysisSettings(settings config.Settings) analysis.Settings {
	ignores := []analysis.VulnerabilityIgnore{}
	for _, ignore := range settings.Vulnerabilities.Ignore {
		ignores = append(ignores, analysis.VulnerabilityIgnore{ID: ignore.ID, Expires: ignore.Expires()})
	}
	return analysis.Settings{CheckVulnerabilities: settings.Vulnerabilities.Enabled, IgnoredVulnerabilities: ignores}
}

func vulnerableDiagnosticKind(settings config.Settings) diagnosticKind {
	return diagnosticKindOf(settings.Vulnerabilities.Enabled, settings.Vulnerabilities.Diagnostic)
}

func outdatedDiagnosticKind(settings config.Settings) diagnosticKind {
	return diagnosticKindOf(settings.Updates.Enabled, settings.Updates.Diagnostic)
}

func diagnosticKindOf(enabled bool, level config.Level) diagnosticKind {
	severity, ok := diagnosticSeverities[level]
	return diagnosticKind{published: enabled && ok, severity: severity}
}
