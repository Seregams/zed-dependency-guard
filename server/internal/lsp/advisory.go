package lsp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/textpos"
)

// unaffectedAction replaces the written version with the nearest unaffected one, as the preferred fix of the
// vulnerability diagnostic. There is none when that version is already written.
func unaffectedAction(uri protocol.DocumentURI, text string, mapper *textpos.Mapper, e analysis.Exposure, vulnerable diagnosticKind) (protocol.CodeAction, bool, error) {
	written, nearest := e.VersionRange, e.NearestUnaffected
	if !e.VersionEditable || nearest == "" || text[written.Start:written.End] == nearest {
		return protocol.CodeAction{}, false, nil
	}
	versionRange, versionErr := lspRange(mapper, written.Start, written.End)
	specRange, specErr := lspRange(mapper, e.Dependency.SpecRange.Start, e.Dependency.SpecRange.End)
	if err := errors.Join(versionErr, specErr); err != nil {
		return protocol.CodeAction{}, false, fmt.Errorf("version of %s: %w", e.Dependency.Name, err)
	}
	action := updateAction(uri, versionRange, e.Dependency.Name, nearest, "nearest unaffected")
	if vulnerable.published {
		action.Diagnostics = []protocol.Diagnostic{vulnerableDiagnostic(specRange, e, vulnerable.severity)}
	}
	action.IsPreferred = true
	return action, true, nil
}

func advisoryActions(e analysis.Exposure) ([]protocol.CodeAction, error) {
	actions := []protocol.CodeAction{}
	for _, vuln := range bySeverity(e.Vulnerabilities) {
		if len(actions) == maxAdvisoryActions {
			break
		}
		if vuln.Page == "" {
			continue
		}
		page, err := json.Marshal(vuln.Page)
		if err != nil {
			return nil, fmt.Errorf("advisory of %s: %w", vuln.ID, err)
		}
		title := fmt.Sprintf("Open advisory %s (%s)", vuln.ID, severityWords[vuln.Severity])
		actions = append(actions, protocol.CodeAction{
			Title:   title,
			Command: &protocol.Command{Title: title, Command: commandOpenAdvisory, Arguments: []json.RawMessage{page}},
		})
	}
	return actions, nil
}

func (s *Server) executeCommand(ctx context.Context, req *jsonrpc2.Request) (any, error) {
	var params protocol.ExecuteCommandParams
	if err := protocol.UnmarshalJSON(req.Params, &params); err != nil {
		return nil, fmt.Errorf("%w: execute command: %w", jsonrpc2.ErrInvalidParams, err)
	}
	if params.Command != commandOpenAdvisory {
		return nil, fmt.Errorf("%w: unknown command %q", jsonrpc2.ErrInvalidParams, params.Command)
	}
	page, err := webPage(params.Arguments)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", jsonrpc2.ErrInvalidParams, commandOpenAdvisory, err)
	}
	go s.showDocument(context.WithoutCancel(ctx), page)
	return nullResult, nil
}

func webPage(arguments []json.RawMessage) (string, error) {
	if len(arguments) != 1 {
		return "", fmt.Errorf("want the page as the only argument, got %d arguments", len(arguments))
	}
	var page string
	if err := json.Unmarshal(arguments[0], &page); err != nil {
		return "", fmt.Errorf("decode page: %w", err)
	}
	parsed, err := url.Parse(page)
	if err != nil {
		return "", fmt.Errorf("parse page: %w", err)
	}
	if !webSchemes[parsed.Scheme] || parsed.Host == "" {
		return "", fmt.Errorf("page %q is not a web address", page)
	}
	return page, nil
}

func (s *Server) showDocument(ctx context.Context, page string) {
	ctx, cancel := context.WithTimeout(ctx, showDocumentWait)
	defer cancel()
	var result protocol.ShowDocumentResult
	params := protocol.ShowDocumentParams{URI: page, External: true}
	if err := s.connection().Call(ctx, methodShowDocument, params).Await(ctx, &result); err != nil {
		s.logger.Warn("open advisory", "page", page, "error", err)
		return
	}
	if !result.Success {
		s.logger.Warn("client did not open the advisory", "page", page)
	}
}
