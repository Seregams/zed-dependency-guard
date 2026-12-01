package lsp

import (
	"cmp"
	"fmt"
	"slices"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/textpos"
)

// inlayHint answers from the last stored lookup and vulnerability check, so hints of untouched dependencies
// stay while the user types.
func (s *Server) inlayHint(req *jsonrpc2.Request) (any, error) {
	var params protocol.InlayHintParams
	if err := protocol.UnmarshalJSON(req.Params, &params); err != nil {
		return nil, fmt.Errorf("%w: inlay hint: %w", jsonrpc2.ErrInvalidParams, err)
	}
	uri := params.TextDocument.URI
	hints := []protocol.InlayHint{}
	doc, ok := s.documents.Get(string(uri))
	if !ok {
		return hints, nil
	}

	mapper := textpos.NewMapper(doc.Text, s.positionEncoding())
	addAfterSpec := func(dep domain.Dependency, hint func(protocol.Position) protocol.InlayHint) error {
		end, err := mapper.Position(dep.SpecRange.End)
		if err != nil {
			return fmt.Errorf("inlay hint %s: %w", uri, err)
		}
		if position := lspPosition(end); rangeContains(params.Range, position) {
			hints = append(hints, hint(position))
		}
		return nil
	}
	exposures, _ := s.analyzer.Exposures(string(uri), doc.Version)
	for _, e := range exposures {
		if err := addAfterSpec(e.Dependency, func(p protocol.Position) protocol.InlayHint { return vulnerableHint(p, e) }); err != nil {
			return nil, err
		}
	}
	for _, lookup := range outdated(s.suggestedUpdates(string(uri), doc.Version)) {
		if err := addAfterSpec(lookup.Dependency, func(p protocol.Position) protocol.InlayHint { return outdatedHint(p, lookup) }); err != nil {
			return nil, err
		}
	}
	slices.SortStableFunc(hints, func(a, b protocol.InlayHint) int {
		return cmp.Or(cmp.Compare(a.Position.Line, b.Position.Line), cmp.Compare(a.Position.Character, b.Position.Character))
	})
	return hints, nil
}
