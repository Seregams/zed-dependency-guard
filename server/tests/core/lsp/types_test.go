package lsp_test

import (
	"net"
	"sync/atomic"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/document"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

type session struct {
	client    *lspclient.Client
	conn      net.Conn
	documents *document.Store
	done      chan runResult
}

type runResult struct {
	code int
	err  error
}

type textRange struct {
	Start textPosition `json:"start"`
	End   textPosition `json:"end"`
}

type textPosition struct {
	Line      int `json:"line"`
	Character int `json:"character"`
}

type noLockfiles struct{}

type blockingParser struct {
	fileName string
	release  chan struct{}
}

type fakeRegistry struct {
	versions map[string][]string
	details  map[string]domain.PackageDetails
}

type slowDetails struct {
	fakeRegistry
}

type fixedClock struct{}

type sessionOptions struct {
	lookups         analysis.Clock
	registry        domain.Registry
	vulnerabilities domain.VulnerabilitySource
	runtimes        domain.RuntimeResolver
	languages       []domain.Language
}

type fixedRuntimes []domain.RuntimeVersion

type knownVulnerabilities map[domain.PackageVersion][]domain.Vulnerability

type failingRegistry struct {
	fakeRegistry
	failures map[string]error
}

type unreachableVulnerabilities struct{}

type countingVulnerabilities struct {
	knownVulnerabilities
	calls *atomic.Int32
}

type noVersionChecks struct{}

type immediateVersionChecks struct{}

type step struct {
	method string
	params any
}

type hoverResult struct {
	Contents markupContent `json:"contents"`
	Range    textRange     `json:"range"`
}

type markupContent struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type inlayHint struct {
	Position    textPosition `json:"position"`
	Label       []labelPart  `json:"label"`
	Tooltip     string       `json:"tooltip"`
	PaddingLeft bool         `json:"paddingLeft"`
}

type labelPart struct {
	Value   string `json:"value"`
	Tooltip string `json:"tooltip"`
}

type codeAction struct {
	Title       string        `json:"title"`
	Kind        string        `json:"kind"`
	Edit        workspaceEdit `json:"edit"`
	Diagnostics []diagnostic  `json:"diagnostics"`
	IsPreferred bool          `json:"isPreferred"`
	Command     *command      `json:"command"`
}

type command struct {
	Title     string   `json:"title"`
	Command   string   `json:"command"`
	Arguments []string `json:"arguments"`
}

type workspaceEdit struct {
	Changes map[string][]textEdit `json:"changes"`
}

type textEdit struct {
	Range   textRange `json:"range"`
	NewText string    `json:"newText"`
}

type publishedDiagnostics struct {
	URI         string       `json:"uri"`
	Version     int          `json:"version"`
	Diagnostics []diagnostic `json:"diagnostics"`
}

type diagnostic struct {
	Range    textRange `json:"range"`
	Severity int       `json:"severity"`
	Code     string    `json:"code"`
	Source   string    `json:"source"`
	Message  string    `json:"message"`
}

type shownMessage struct {
	Type    int    `json:"type"`
	Message string `json:"message"`
}
