package textpos

import (
	"fmt"
	"slices"
	"unicode/utf16"
	"unicode/utf8"
)

// NewMapper indexes line starts once. Positions count UTF-8 bytes for EncodingUTF8 and UTF-16 code units
// otherwise.
func NewMapper(text string, encoding Encoding) *Mapper {
	return &Mapper{text: text, encoding: encoding, lineStarts: lineStarts(text)}
}

func (m *Mapper) Position(offset int) (Position, error) {
	if offset < 0 || offset > len(m.text) {
		return Position{}, fmt.Errorf("offset %d in %d bytes: %w", offset, len(m.text), ErrOutOfRange)
	}
	if offset < len(m.text) && !utf8.RuneStart(m.text[offset]) {
		return Position{}, fmt.Errorf("offset %d: %w", offset, ErrNotRuneBoundary)
	}

	line, found := slices.BinarySearch(m.lineStarts, offset)
	if !found {
		line--
	}
	return Position{Line: line, Character: m.units(m.text[m.lineStarts[line]:offset])}, nil
}

// Offset converts a position to a byte offset. A character past the end of its line points to the end of the
// line, one inside a character to its start.
func (m *Mapper) Offset(pos Position) (int, error) {
	if pos.Line < 0 || pos.Character < 0 || pos.Line >= len(m.lineStarts) {
		return 0, fmt.Errorf("position %d:%d in %d lines: %w", pos.Line, pos.Character, len(m.lineStarts), ErrOutOfRange)
	}
	start := m.lineStarts[pos.Line]
	line := m.text[start:m.lineEnd(pos.Line)]
	return start + m.byteOffsetInLine(line, pos.Character), nil
}

func (m *Mapper) lineEnd(line int) int {
	if line+1 >= len(m.lineStarts) {
		return len(m.text)
	}
	end := m.lineStarts[line+1] - 1
	if m.text[end] == '\n' && end > 0 && m.text[end-1] == '\r' {
		end--
	}
	return end
}

func (m *Mapper) byteOffsetInLine(line string, character int) int {
	if m.encoding == EncodingUTF8 {
		if character >= len(line) {
			return len(line)
		}
		for character > 0 && !utf8.RuneStart(line[character]) {
			character--
		}
		return character
	}

	units := 0
	for i, r := range line {
		width := utf16.RuneLen(r)
		if units+width > character {
			return i
		}
		units += width
	}
	return len(line)
}

func (m *Mapper) units(s string) int {
	if m.encoding == EncodingUTF8 {
		return len(s)
	}
	units := 0
	for _, r := range s {
		units += utf16.RuneLen(r)
	}
	return units
}

func lineStarts(text string) []int {
	starts := []int{0}
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\n':
			starts = append(starts, i+1)
		case '\r':
			if i+1 < len(text) && text[i+1] == '\n' {
				i++
			}
			starts = append(starts, i+1)
		}
	}
	return starts
}
