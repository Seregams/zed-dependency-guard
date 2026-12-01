package lsp

import (
	"fmt"
	"slices"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/shared/textpos"
)

func (s *Server) initialize(req *jsonrpc2.Request) (any, error) {
	var params protocol.ParamInitialize
	if err := protocol.UnmarshalJSON(req.Params, &params); err != nil {
		return nil, fmt.Errorf("%w: initialize: %w", jsonrpc2.ErrInvalidParams, err)
	}

	encoding, encodingKind := negotiatePositionEncoding(params.Capabilities)
	s.start(encoding, clientFeaturesOf(params.Capabilities))
	s.logger.Info("initialized", "client", clientName(params.ClientInfo), "positionEncoding", encoding)

	return protocol.InitializeResult{
		Capabilities: protocol.ServerCapabilities{
			PositionEncoding: &encodingKind,
			TextDocumentSync: &protocol.TextDocumentSyncOptions{
				OpenClose: true,
				Change:    protocol.Full,
			},
			HoverProvider:          &protocol.HoverOptions{},
			InlayHintProvider:      &protocol.InlayHintRegistrationOptions{},
			CodeActionProvider:     &protocol.CodeActionOptions{CodeActionKinds: []protocol.CodeActionKind{protocol.QuickFix}},
			ExecuteCommandProvider: &protocol.ExecuteCommandOptions{Commands: []string{commandOpenAdvisory}},
		},
		ServerInfo: &protocol.ServerInfo{Name: serverName, Version: s.version},
	}, nil
}

func (s *Server) shutdown() (any, error) {
	s.setState(lifecycleShutDown)
	s.logger.Info("shutdown requested")
	return nullResult, nil
}

func (s *Server) requestExit() {
	s.exitOnce.Do(func() { close(s.exit) })
}

func (s *Server) start(encoding textpos.Encoding, client clientFeatures) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = lifecycleRunning
	s.encoding = encoding
	s.client = client
}

func negotiatePositionEncoding(caps protocol.ClientCapabilities) (textpos.Encoding, protocol.PositionEncodingKind) {
	if caps.General != nil && slices.Contains(caps.General.PositionEncodings, protocol.UTF8) {
		return textpos.EncodingUTF8, protocol.UTF8
	}
	return textpos.EncodingUTF16, protocol.UTF16
}

func clientFeaturesOf(caps protocol.ClientCapabilities) clientFeatures {
	return clientFeatures{
		inlayHintRefresh: caps.Workspace.InlayHint != nil && caps.Workspace.InlayHint.RefreshSupport,
		watchedFiles:     caps.Workspace.DidChangeWatchedFiles.DynamicRegistration,
		showDocument:     caps.Window.ShowDocument != nil && caps.Window.ShowDocument.Support,
	}
}

func clientName(info *protocol.ClientInfo) string {
	if info == nil {
		return "unknown"
	}
	return info.Name + " " + info.Version
}
