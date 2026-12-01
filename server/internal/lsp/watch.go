package lsp

import (
	"context"
	"slices"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"
)

// watchLockfiles asks the client to report changes of the lock-files the ecosystems read, when it supports
// dynamic registration.
func (s *Server) watchLockfiles(ctx context.Context) {
	if !s.clientSupport().watchedFiles {
		return
	}
	watchers := []protocol.FileSystemWatcher{}
	for _, name := range s.analyzer.LockfileNames() {
		pattern := watchPatternPrefix + name
		watchers = append(watchers, protocol.FileSystemWatcher{GlobPattern: protocol.GlobPattern{Pattern: &pattern}})
	}
	params := protocol.RegistrationParams{Registrations: []protocol.Registration{{
		ID:              lockfileWatchersID,
		Method:          methodDidChangeWatchedFiles,
		RegisterOptions: protocol.DidChangeWatchedFilesRegistrationOptions{Watchers: watchers},
	}}}
	go s.register(context.WithoutCancel(ctx), params)
}

func (s *Server) register(ctx context.Context, params protocol.RegistrationParams) {
	ctx, cancel := context.WithTimeout(ctx, registerCapabilityWait)
	defer cancel()
	if err := s.connection().Call(ctx, methodRegisterCapability, params).Await(ctx, nil); err != nil {
		s.logger.Warn("register lock-file watchers", "error", err)
	}
}

func (s *Server) didChangeWatchedFiles(ctx context.Context, req *jsonrpc2.Request) {
	params, ok := decodeNotification[protocol.DidChangeWatchedFilesParams](s.logger, req)
	if !ok {
		return
	}
	keys := []string{}
	for _, change := range params.Changes {
		keys = append(keys, s.analyzer.DocumentsReading(change.URI.Path())...)
	}
	slices.Sort(keys)
	for _, key := range slices.Compact(keys) {
		if doc, ok := s.documents.Get(key); ok {
			s.logger.Debug("lock-file changed, analyzing again", "uri", key)
			s.analyze(ctx, protocol.DocumentURI(key), doc.Version, doc.Text)
		}
	}
}
