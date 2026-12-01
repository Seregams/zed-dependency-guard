package lsp

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/config"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/document"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/textpos"
)

type Config struct {
	Version   string
	Logger    *slog.Logger
	Documents *document.Store
	Analysis  analysis.Config
	Clock     Clock
}

type Clock interface {
	Now() time.Time
}

type Server struct {
	version   string
	logger    *slog.Logger
	documents *document.Store
	analyzer  *analysis.Analyzer
	clock     Clock
	mu        sync.Mutex
	state     lifecycle
	encoding  textpos.Encoding
	client    clientFeatures
	applied   appliedSettings
	conn      *jsonrpc2.Connection
	exit      chan struct{}
	exitOnce  sync.Once
}

type clientFeatures struct {
	inlayHintRefresh bool
	watchedFiles     bool
	showDocument     bool
}

type appliedSettings struct {
	settings config.Settings
	problems string
}

type configurationParams struct {
	Settings json.RawMessage `json:"settings"`
}

type diagnosticKind struct {
	published bool
	severity  protocol.DiagnosticSeverity
}

type binder struct {
	server *Server
}

type preemptFunc func(ctx context.Context, req *jsonrpc2.Request) (any, error)

type streamDialer struct {
	stream io.ReadWriteCloser
}

type stdioStream struct {
	io.ReadCloser
	io.Writer
}

type hoverData struct {
	dep                  domain.Dependency
	versionCheck         analysis.VersionCheck
	checked              bool
	installed            analysis.Installation
	resolved             bool
	vulnerable           analysis.VulnerableDependency
	vulnerableFound      bool
	checkErr             error
	details              domain.PackageDetails
	updatesIgnore        config.PackageIgnore
	updatesIgnored       bool
	vulnerabilityIgnores []config.VulnerabilityIgnore
}
