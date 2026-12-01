package lsp

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/textpos"
)

func (s *Server) codeAction(req *jsonrpc2.Request) (any, error) {
	var params protocol.CodeActionParams
	if err := protocol.UnmarshalJSON(req.Params, &params); err != nil {
		return nil, fmt.Errorf("%w: code action: %w", jsonrpc2.ErrInvalidParams, err)
	}
	uri := params.TextDocument.URI
	actions := []protocol.CodeAction{}
	fixes, links := quickFixRequested(params.Context.Only), len(params.Context.Only) == 0 && s.clientSupport().showDocument
	doc, ok := s.documents.Get(string(uri))
	if !ok || !fixes && !links {
		return actions, nil
	}

	mapper := textpos.NewMapper(doc.Text, s.positionEncoding())
	from, fromErr := mapper.Offset(textPosition(params.Range.Start))
	to, toErr := mapper.Offset(textPosition(params.Range.End))
	if err := errors.Join(fromErr, toErr); err != nil {
		s.logger.Debug("code action range outside the document", "uri", uri, "error", err)
		return actions, nil
	}
	meets := func(dep domain.Dependency) bool { return dep.NameRange.Start <= to && dep.SpecRange.End >= from }
	settings := s.currentSettings()
	vulnerableKind, outdatedKind := vulnerableDiagnosticKind(settings), outdatedDiagnosticKind(settings)

	edits, advisories, offered := map[int][]protocol.CodeAction{}, map[int][]protocol.CodeAction{}, map[int]string{}
	vulnerableDeps, _ := s.analyzer.VulnerableDependencies(string(uri), doc.Version)
	for _, vulnerable := range vulnerableDeps {
		start := vulnerable.Dependency.NameRange.Start
		if !meets(vulnerable.Dependency) {
			continue
		}
		if fixes {
			fix, ok, err := unaffectedAction(uri, doc.Text, mapper, vulnerable, vulnerableKind)
			if err != nil {
				return nil, fmt.Errorf("code action %s: %w", uri, err)
			}
			if ok {
				edits[start], offered[start] = []protocol.CodeAction{fix}, vulnerable.NearestSafeVersion
			}
		}
		if links {
			found, err := advisoryActions(vulnerable)
			if err != nil {
				return nil, fmt.Errorf("code action %s: %w", uri, err)
			}
			advisories[start] = found
		}
	}

	for _, check := range s.suggestedUpdates(string(uri), doc.Version) {
		dep := check.Dependency
		if !fixes || check.Err != nil || !check.VersionEditable || !meets(dep) {
			continue
		}
		updates, err := updateActions(uri, doc.Text, mapper, check, offered[dep.NameRange.Start], outdatedKind)
		if err != nil {
			return nil, fmt.Errorf("code action %s: %w", uri, err)
		}
		edits[dep.NameRange.Start] = append(edits[dep.NameRange.Start], updates...)
	}

	starts := append(slices.Collect(maps.Keys(edits)), slices.Collect(maps.Keys(advisories))...)
	slices.Sort(starts)
	for _, start := range slices.Compact(starts) {
		actions = append(actions, edits[start]...)
		actions = append(actions, advisories[start]...)
	}
	return actions, nil
}

func updateActions(
	uri protocol.DocumentURI, text string, mapper *textpos.Mapper, check analysis.VersionCheck, offered string, outdatedKind diagnosticKind,
) ([]protocol.CodeAction, error) {
	written, dep := check.VersionRange, check.Dependency
	versionRange, versionErr := lspRange(mapper, written.Start, written.End)
	specRange, specErr := lspRange(mapper, dep.SpecRange.Start, dep.SpecRange.End)
	if err := errors.Join(versionErr, specErr); err != nil {
		return nil, fmt.Errorf("version of %s: %w", dep.Name, err)
	}
	current, latest := text[written.Start:written.End], check.Latest
	fixesOutdated := func(action protocol.CodeAction) protocol.CodeAction {
		if outdatedKind.published {
			action.Diagnostics = []protocol.Diagnostic{outdatedDiagnostic(specRange, check, outdatedKind.severity)}
		}
		return action
	}

	actions := []protocol.CodeAction{}
	if latest.Compatible != "" && !slices.Contains([]string{current, offered}, latest.Compatible) {
		actions = append(actions, updateAction(uri, versionRange, dep.Name, latest.Compatible, "latest compatible"))
	}
	if latest.StableOutsideRequirement && hasNewerInSameMajor(latest) && !slices.Contains([]string{current, latest.Compatible, offered}, latest.SameMajor) {
		actions = append(actions, updateAction(uri, versionRange, dep.Name, latest.SameMajor, "latest in current major"))
	}
	if latest.StableOutsideRequirement && !slices.Contains([]string{current, offered}, latest.Stable) {
		actions = append(actions, fixesOutdated(updateAction(uri, versionRange, dep.Name, latest.Stable, "latest stable")))
	}
	if latest.PrereleaseOutsideRequirement && !slices.Contains([]string{current, offered}, latest.Prerelease) {
		actions = append(actions, fixesOutdated(updateAction(uri, versionRange, dep.Name, latest.Prerelease, "latest pre-release")))
	}
	return actions, nil
}

func updateAction(uri protocol.DocumentURI, versionRange protocol.Range, name, version, label string) protocol.CodeAction {
	return protocol.CodeAction{
		Title: fmt.Sprintf("Update %s to %s (%s)", name, version, label),
		Kind:  protocol.QuickFix,
		Edit: &protocol.WorkspaceEdit{Changes: map[protocol.DocumentURI][]protocol.TextEdit{
			uri: {{Range: versionRange, NewText: version}},
		}},
	}
}

func quickFixRequested(only []protocol.CodeActionKind) bool {
	return len(only) == 0 || slices.ContainsFunc(only, func(kind protocol.CodeActionKind) bool {
		return kind == "" || kind == protocol.QuickFix
	})
}
