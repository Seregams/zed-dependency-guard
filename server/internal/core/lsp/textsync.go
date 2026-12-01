package lsp

import (
	"context"
	"log/slog"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/document"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func (s *Server) didOpen(ctx context.Context, req *jsonrpc2.Request) {
	params, ok := decodeNotification[protocol.DidOpenTextDocumentParams](s.logger, req)
	if !ok || !s.tracks(params.TextDocument.URI) {
		return
	}
	item := params.TextDocument
	s.documents.Open(document.Document{URI: string(item.URI), Version: item.Version, Text: item.Text})
	s.logger.Info("document opened", "uri", item.URI, "version", item.Version)
	s.analyze(ctx, item.URI, item.Version, item.Text)
}

func (s *Server) didChange(ctx context.Context, req *jsonrpc2.Request) {
	params, ok := decodeNotification[protocol.DidChangeTextDocumentParams](s.logger, req)
	if !ok || !s.tracks(params.TextDocument.URI) {
		return
	}
	uri := string(params.TextDocument.URI)
	text, ok := fullText(params.ContentChanges)
	if !ok {
		s.logger.Warn("ignored change without full document text", "uri", uri)
		return
	}
	if err := s.documents.Update(uri, params.TextDocument.Version, text); err != nil {
		s.logger.Debug("ignored document change", "error", err)
		return
	}
	s.analyze(ctx, params.TextDocument.URI, params.TextDocument.Version, text)
}

func (s *Server) didClose(ctx context.Context, req *jsonrpc2.Request) {
	params, ok := decodeNotification[protocol.DidCloseTextDocumentParams](s.logger, req)
	if !ok || !s.tracks(params.TextDocument.URI) {
		return
	}
	s.documents.Close(string(params.TextDocument.URI))
	s.analyzer.Forget(string(params.TextDocument.URI))
	s.publishDiagnostics(ctx, params.TextDocument.URI, 0, []protocol.Diagnostic{})
	s.logger.Info("document closed", "uri", params.TextDocument.URI)
}

func (s *Server) tracks(uri protocol.DocumentURI) bool {
	return uri != "" && s.analyzer.Supports(uri.Path())
}

func (s *Server) analyze(ctx context.Context, uri protocol.DocumentURI, version int32, text string) {
	doc := analysis.Document{Key: string(uri), Version: version, Source: domain.Source{Path: uri.Path(), Text: text}}
	if err := s.analyzer.Analyze(ctx, doc); err != nil {
		s.logger.Debug("manifest not analyzed", "uri", uri, "version", version, "error", err)
	}
}

func fullText(changes []protocol.TextDocumentContentChangeEvent) (string, bool) {
	if len(changes) == 0 {
		return "", false
	}
	last := changes[len(changes)-1]
	if last.Range != nil {
		return "", false
	}
	return last.Text, true
}

func decodeNotification[T any](logger *slog.Logger, req *jsonrpc2.Request) (T, bool) {
	var params T
	if err := protocol.UnmarshalJSON(req.Params, &params); err != nil {
		logger.Warn("ignored notification with invalid params", "method", req.Method, "error", err)
		return params, false
	}
	return params, true
}
