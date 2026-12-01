package lsp

import (
	"context"

	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/document"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/textpos"
)

func (s *Server) publishFindings(ctx context.Context, doc document.Document) {
	settings := s.currentSettings()
	vulnerable, outdatedKind := vulnerableDiagnosticKind(settings), outdatedDiagnosticKind(settings)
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

	if vulnerable.published {
		exposures, _ := s.analyzer.Exposures(doc.URI, doc.Version)
		for _, e := range exposures {
			addOverSpec(e.Dependency, func(r protocol.Range) protocol.Diagnostic { return vulnerableDiagnostic(r, e, vulnerable.severity) })
		}
	}
	if outdatedKind.published {
		for _, lookup := range outdated(s.suggestedUpdates(doc.URI, doc.Version)) {
			addOverSpec(lookup.Dependency, func(r protocol.Range) protocol.Diagnostic {
				return outdatedDiagnostic(r, lookup, outdatedKind.severity)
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
