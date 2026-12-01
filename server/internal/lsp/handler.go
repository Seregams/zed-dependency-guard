package lsp

import (
	"context"
	"fmt"

	"golang.org/x/exp/jsonrpc2"
)

// handle routes one client message and enforces the LSP lifecycle.
func (s *Server) handle(ctx context.Context, req *jsonrpc2.Request) (any, error) {
	if req.Method == methodExit {
		s.requestExit()
		return nil, nil
	}

	switch s.currentState() {
	case lifecycleUninitialized:
		if req.Method == methodInitialize {
			return s.initialize(req)
		}
		return rejectBeforeInitialize(req)
	case lifecycleShutDown:
		return rejectAfterShutdown(req)
	case lifecycleRunning:
	}

	switch req.Method {
	case methodInitialize:
		return nil, fmt.Errorf("%w: server is already initialized", jsonrpc2.ErrInvalidRequest)
	case methodInitialized:
		s.watchLockfiles(ctx)
		return nil, nil
	case methodShutdown:
		return s.shutdown()
	case methodDidOpen:
		s.didOpen(ctx, req)
		return nil, nil
	case methodDidChange:
		s.didChange(ctx, req)
		return nil, nil
	case methodDidClose:
		s.didClose(ctx, req)
		return nil, nil
	case methodHover:
		return s.hover(ctx, req)
	case methodInlayHint:
		return s.inlayHint(req)
	case methodCodeAction:
		return s.codeAction(req)
	case methodExecuteCommand:
		return s.executeCommand(ctx, req)
	case methodDidChangeWatchedFiles:
		s.didChangeWatchedFiles(ctx, req)
		return nil, nil
	case methodDidChangeConfiguration:
		s.didChangeConfiguration(ctx, req)
		return nil, nil
	}
	return s.unhandled(req)
}

func rejectBeforeInitialize(req *jsonrpc2.Request) (any, error) {
	if !req.IsCall() {
		return nil, nil
	}
	return nil, errServerNotInitialized
}

func rejectAfterShutdown(req *jsonrpc2.Request) (any, error) {
	if !req.IsCall() {
		return nil, nil
	}
	return nil, fmt.Errorf("%w: server is shut down", jsonrpc2.ErrInvalidRequest)
}

func (s *Server) unhandled(req *jsonrpc2.Request) (any, error) {
	if !req.IsCall() {
		s.logger.Debug("ignored notification", "method", req.Method)
		return nil, nil
	}
	return nil, jsonrpc2.ErrNotHandled
}
