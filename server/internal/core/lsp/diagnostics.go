package lsp

import (
	"context"

	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/document"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/textpos"
)

func (s *Server) publishFindings(ctx context.Context, doc document.Document) {
	settings := s.currentSettings()
	vulnerableKind, outdatedKind := vulnerableDiagnosticKind(settings), outdatedDiagnosticKind(settings)
	mapper := textpos.NewMapper(doc.Text, s.positionEncoding())
	diagnostics := []protocol.Diagnostic{}
	addOverSpec := func(dep domain.Dependency, diagnostic func(protocol.Range) protocol.Diagnostic) {
		specRange, err := lspRange(mapper, dep.SpecRange.Start, dep.SpecRange.End)
		if err != nil {
			s.logger.Warn("diagnostic outside the document", "uri", doc.URI, "dependency", dep.Name, "error", err)
			return
		}
		diagnostics = append(diagnostics, diagnostic(specRange))
	}

	if vulnerableKind.published {
		vulnerableDeps, _ := s.analyzer.VulnerableDependencies(doc.URI, doc.Version)
		for _, vulnerable := range vulnerableDeps {
			addOverSpec(vulnerable.Dependency, func(r protocol.Range) protocol.Diagnostic {
				return vulnerableDiagnostic(r, vulnerable, vulnerableKind.severity)
			})
		}
	}
	if outdatedKind.published {
		for _, check := range outdated(s.suggestedUpdates(doc.URI, doc.Version)) {
			addOverSpec(check.Dependency, func(r protocol.Range) protocol.Diagnostic {
				return outdatedDiagnostic(r, check, outdatedKind.severity)
			})
		}
	}
	s.publishDiagnostics(ctx, protocol.DocumentURI(doc.URI), doc.Version, diagnostics)
}

func specDiagnostic(specRange protocol.Range, severity protocol.DiagnosticSeverity, code, message string) protocol.Diagnostic {
	return protocol.Diagnostic{
		Range:    specRange,
		Severity: severity,
		Code:     protocol.DiagnosticCodeFromString(code),
		Source:   serverName,
		Message:  protocol.DiagnosticMessageFromString(message),
	}
}

func (s *Server) publishDiagnostics(ctx context.Context, uri protocol.DocumentURI, version int32, diagnostics []protocol.Diagnostic) {
	params := protocol.PublishDiagnosticsParams{URI: uri, Version: version, Diagnostics: diagnostics}
	if err := s.connection().Notify(ctx, methodPublishDiagnostics, params); err != nil {
		s.logger.Warn("publish diagnostics", "uri", uri, "error", err)
	}
}
