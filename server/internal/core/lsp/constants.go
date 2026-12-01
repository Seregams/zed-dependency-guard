package lsp

import (
	"encoding/json"
	"strings"
	"time"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/config"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

const serverName = "dependency-guard"

const (
	methodInitialize  = "initialize"
	methodInitialized = "initialized"
	methodShutdown    = "shutdown"
	methodExit        = "exit"
	methodDidOpen     = "textDocument/didOpen"
	methodDidChange   = "textDocument/didChange"
	methodDidClose    = "textDocument/didClose"
	methodHover       = "textDocument/hover"
	methodInlayHint   = "textDocument/inlayHint"
	methodCodeAction  = "textDocument/codeAction"

	methodExecuteCommand         = "workspace/executeCommand"
	methodShowDocument           = "window/showDocument"
	methodDidChangeConfiguration = "workspace/didChangeConfiguration"
	methodShowMessage            = "window/showMessage"

	methodCancelRequest = "$/cancelRequest"

	methodPublishDiagnostics    = "textDocument/publishDiagnostics"
	methodInlayHintRefresh      = "workspace/inlayHint/refresh"
	methodRegisterCapability    = "client/registerCapability"
	methodDidChangeWatchedFiles = "workspace/didChangeWatchedFiles"
)

const (
	lockfileWatchersID     = "dependency-guard/lockfiles"
	watchPatternPrefix     = "**/"
	registerCapabilityWait = 5 * time.Second
)

const (
	hoverDetailsWait = 1 * time.Second
	day              = 24 * time.Hour
	month            = 30 * day
	year             = 365 * day
)

var markdownEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "<", `\<`, ">", `\>`, "#", `\#`,
	"\r\n", " ", "\n", " ", "\r", " ",
)

const (
	outdatedCode         = "dependency-guard/outdated"
	outdatedHintPrefix   = "↑ "
	hintVersionSeparator = " · "
	inlayHintRefreshWait = 5 * time.Second
)

const settingsProblemPrefix = "Dependency Guard settings not applied, defaults kept: "

var diagnosticSeverities = map[config.Level]protocol.DiagnosticSeverity{
	config.LevelHint:    protocol.SeverityHint,
	config.LevelInfo:    protocol.SeverityInformation,
	config.LevelWarning: protocol.SeverityWarning,
	config.LevelError:   protocol.SeverityError,
}

const (
	vulnerableCode          = "dependency-guard/vulnerable"
	vulnerableHintPrefix    = "⚠ "
	unknownSeverityHint     = "VULNERABLE"
	nearestHintSeparator    = " → "
	maxMessageIDs           = 4
	maxHoverVulnerabilities = 10
	maxListedVersions       = 5
)

const (
	commandOpenAdvisory = "dependency-guard.openAdvisory"
	maxAdvisoryActions  = 5
	showDocumentWait    = 5 * time.Second
)

var webSchemes = map[string]bool{"https": true, "http": true}

var severityWords = map[domain.Severity]string{
	domain.SeverityUnknown:  "severity unknown",
	domain.SeverityLow:      "low",
	domain.SeverityMedium:   "medium",
	domain.SeverityHigh:     "high",
	domain.SeverityCritical: "critical",
}

const codeServerNotInitialized = -32002

var errServerNotInitialized = jsonrpc2.NewError(codeServerNotInitialized, "server is not initialized")

const (
	exitCodeClean   = 0
	exitCodeUnclean = 1
)

var nullResult = json.RawMessage("null")

var specKindLabels = map[domain.SpecKind]string{
	domain.SpecKindConstraint:  "Version constraint",
	domain.SpecKindTag:         "Tag",
	domain.SpecKindWorkspace:   "Workspace package",
	domain.SpecKindPath:        "Local path",
	domain.SpecKindGit:         "Git repository",
	domain.SpecKindURL:         "URL",
	domain.SpecKindPlatform:    "Platform requirement",
	domain.SpecKindUnsupported: "Unsupported spec",
}
