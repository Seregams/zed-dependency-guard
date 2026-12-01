package lsp

import (
	"fmt"

	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/shared/textpos"
)

func lspRange(mapper *textpos.Mapper, start, end int) (protocol.Range, error) {
	from, err := mapper.Position(start)
	if err != nil {
		return protocol.Range{}, fmt.Errorf("range start %d: %w", start, err)
	}
	to, err := mapper.Position(end)
	if err != nil {
		return protocol.Range{}, fmt.Errorf("range end %d: %w", end, err)
	}
	return protocol.Range{Start: lspPosition(from), End: lspPosition(to)}, nil
}

func lspPosition(pos textpos.Position) protocol.Position {
	return protocol.Position{Line: uint32(pos.Line), Character: uint32(pos.Character)}
}

func textPosition(pos protocol.Position) textpos.Position {
	return textpos.Position{Line: int(pos.Line), Character: int(pos.Character)}
}

func rangeContains(r protocol.Range, pos protocol.Position) bool {
	return !positionBefore(pos, r.Start) && !positionBefore(r.End, pos)
}

func positionBefore(a, b protocol.Position) bool {
	return a.Line < b.Line || (a.Line == b.Line && a.Character < b.Character)
}
