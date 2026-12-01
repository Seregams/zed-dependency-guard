package lsp

import (
	"context"
	"fmt"
	"io"

	"golang.org/x/exp/jsonrpc2"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/config"
	"github.com/Seregams/zed-dependency-guard/server/internal/textpos"
)

func New(cfg Config) *Server {
	s := &Server{
		version:   cfg.Version,
		logger:    cfg.Logger,
		documents: cfg.Documents,
		clock:     cfg.Clock,
		state:     lifecycleUninitialized,
		applied:   appliedSettings{settings: config.Default()},
		exit:      make(chan struct{}),
	}
	s.analyzer = analysis.New(cfg.Analysis, s.lookedUp)
	s.analyzer.Configure(analysisSettings(config.Default()))
	return s
}

func StdioStream(in io.ReadCloser, out io.Writer) io.ReadWriteCloser {
	return stdioStream{ReadCloser: in, Writer: out}
}

// Run serves the protocol until exit, a closed stream or a cancelled ctx, and returns the exit code the
// protocol requires.
func (s *Server) Run(ctx context.Context, stream io.ReadWriteCloser) (int, error) {
	conn, err := jsonrpc2.Dial(ctx, streamDialer{stream: stream}, binder{server: s})
	if err != nil {
		return exitCodeUnclean, fmt.Errorf("open lsp connection: %w", err)
	}

	closed := make(chan error, 1)
	go func() { closed <- conn.Wait() }()

	select {
	case <-s.exit:
		s.closeStream(stream)
	case err := <-closed:
		s.logger.Info("client closed the connection", "reason", err)
	case <-ctx.Done():
		s.closeStream(stream)
		return exitCodeUnclean, fmt.Errorf("serve lsp: %w", ctx.Err())
	}

	return s.exitCode(), nil
}

func (s *Server) closeStream(stream io.Closer) {
	if err := stream.Close(); err != nil {
		s.logger.Warn("close lsp stream", "error", err)
	}
}

func (s *Server) exitCode() int {
	if s.currentState() == lifecycleShutDown {
		return exitCodeClean
	}
	return exitCodeUnclean
}

func (s *Server) currentState() lifecycle {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *Server) positionEncoding() textpos.Encoding {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.encoding
}

func (s *Server) currentSettings() config.Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applied.settings
}

func (s *Server) swapSettings(next appliedSettings) appliedSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.applied
	s.applied = next
	return previous
}

func (s *Server) clientSupport() clientFeatures {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client
}

func (s *Server) setState(state lifecycle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state = state
}

func (s *Server) connection() *jsonrpc2.Connection {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn
}

func (b binder) Bind(_ context.Context, conn *jsonrpc2.Connection) (jsonrpc2.ConnectionOptions, error) {
	b.server.mu.Lock()
	b.server.conn = conn
	b.server.mu.Unlock()
	return jsonrpc2.ConnectionOptions{
		Handler:   jsonrpc2.HandlerFunc(b.server.handle),
		Preempter: preemptFunc(b.server.preempt),
	}, nil
}

func (d streamDialer) Dial(context.Context) (io.ReadWriteCloser, error) {
	return d.stream, nil
}
