package lsp

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/textpos"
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
	vulnerable, outdatedKind := vulnerableDiagnosticKind(settings), outdatedDiagnosticKind(settings)

	edits, advisories, offered := map[int][]protocol.CodeAction{}, map[int][]protocol.CodeAction{}, map[int]string{}
	exposures, _ := s.analyzer.Exposures(string(uri), doc.Version)
	for _, e := range exposures {
		start := e.Dependency.NameRange.Start
		if !meets(e.Dependency) {
			continue
		}
		if fixes {
			fix, ok, err := unaffectedAction(uri, doc.Text, mapper, e, vulnerable)
			if err != nil {
				return nil, fmt.Errorf("code action %s: %w", uri, err)
			}
			if ok {
				edits[start], offered[start] = []protocol.CodeAction{fix}, e.NearestUnaffected
			}
		}
		if links {
			found, err := advisoryActions(e)
			if err != nil {
				return nil, fmt.Errorf("code action %s: %w", uri, err)
			}
			advisories[start] = found
		}
	}

	for _, lookup := range s.suggestedUpdates(string(uri), doc.Version) {
		dep := lookup.Dependency
		if !fixes || lookup.Err != nil || !lookup.VersionEditable || !meets(dep) {
			continue
		}
		updates, err := updateActions(uri, doc.Text, mapper, lookup, offered[dep.NameRange.Start], outdatedKind)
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

// updateActions offers the latest versions that differ from the written one and from offered, the version
// another action already offers.
func updateActions(
	uri protocol.DocumentURI, text string, mapper *textpos.Mapper, lookup analysis.Lookup, offered string, outdatedKind diagnosticKind,
) ([]protocol.CodeAction, error) {
	written, dep := lookup.VersionRange, lookup.Dependency
	versionRange, versionErr := lspRange(mapper, written.Start, written.End)
	specRange, specErr := lspRange(mapper, dep.SpecRange.Start, dep.SpecRange.End)
	if err := errors.Join(versionErr, specErr); err != nil {
		return nil, fmt.Errorf("version of %s: %w", dep.Name, err)
	}
	current, latest := text[written.Start:written.End], lookup.Latest
	fixesOutdated := func(action protocol.CodeAction) protocol.CodeAction {
		if outdatedKind.published {
			action.Diagnostics = []protocol.Diagnostic{outdatedDiagnostic(specRange, lookup, outdatedKind.severity)}
		}
		return action
	}

	actions := []protocol.CodeAction{}
	if latest.Compatible != "" && !slices.Contains([]string{current, offered}, latest.Compatible) {
		actions = append(actions, updateAction(uri, versionRange, dep.Name, latest.Compatible, "latest compatible"))
	}
	if latest.StableIsNewer && sameMajorDiffers(latest) && !slices.Contains([]string{current, latest.Compatible, offered}, latest.SameMajor) {
		actions = append(actions, updateAction(uri, versionRange, dep.Name, latest.SameMajor, "latest in current major"))
	}
	if latest.StableIsNewer && !slices.Contains([]string{current, offered}, latest.Stable) {
		actions = append(actions, fixesOutdated(updateAction(uri, versionRange, dep.Name, latest.Stable, "latest stable")))
	}
	if latest.PrereleaseIsNewer && !slices.Contains([]string{current, offered}, latest.Prerelease) {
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
