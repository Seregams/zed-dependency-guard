package lsp

import (
	"context"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"
)

func (f preemptFunc) Preempt(ctx context.Context, req *jsonrpc2.Request) (any, error) {
	return f(ctx, req)
}

// preempt handles $/cancelRequest as soon as it is read, ahead of the queue of messages handled one at a
// time.
func (s *Server) preempt(_ context.Context, req *jsonrpc2.Request) (any, error) {
	if req.Method != methodCancelRequest {
		return nil, jsonrpc2.ErrNotHandled
	}
	s.cancelRequest(req)
	return nil, nil
}

func (s *Server) cancelRequest(req *jsonrpc2.Request) {
	params, ok := decodeNotification[protocol.CancelParams](s.logger, req)
	if !ok {
		return
	}
	id, ok := requestID(params.ID)
	if !ok {
		s.logger.Warn("ignored cancellation without a request id")
		return
	}
	s.connection().Cancel(id)
}

func requestID(id protocol.CancelParamsId) (jsonrpc2.ID, bool) {
	switch {
	case id.Int32 != nil:
		return jsonrpc2.Int64ID(int64(*id.Int32)), true
	case id.String != nil:
		return jsonrpc2.StringID(*id.String), true
	default:
		return jsonrpc2.ID{}, false
	}
}
