package textpos_test

import (
	"errors"
	"testing"
	"unicode/utf8"

	"github.com/Seregams/zed-dependency-guard/server/internal/shared/textpos"
)

func TestPosition(t *testing.T) {
	tests := []struct {
		name     string
		text     string
		offset   int
		encoding textpos.Encoding
		want     textpos.Position
	}{
		{name: "start of empty text", text: "", offset: 0, encoding: textpos.EncodingUTF16, want: pos(0, 0)},
		{name: "ascii second line", text: "ab\ncd", offset: 4, encoding: textpos.EncodingUTF16, want: pos(1, 1)},
		{name: "end of text", text: "ab\ncd", offset: 5, encoding: textpos.EncodingUTF16, want: pos(1, 2)},
		{name: "after trailing newline", text: "a\n", offset: 2, encoding: textpos.EncodingUTF16, want: pos(1, 0)},
		{name: "cyrillic in utf-16", text: "имя\nверсия", offset: 13, encoding: textpos.EncodingUTF16, want: pos(1, 3)},
		{name: "cyrillic in utf-8", text: "имя\nверсия", offset: 13, encoding: textpos.EncodingUTF8, want: pos(1, 6)},
		{name: "after emoji in utf-16", text: "a😀b", offset: 5, encoding: textpos.EncodingUTF16, want: pos(0, 3)},
		{name: "after emoji in utf-8", text: "a😀b", offset: 5, encoding: textpos.EncodingUTF8, want: pos(0, 5)},
		{name: "crlf line break", text: "a\r\nb", offset: 3, encoding: textpos.EncodingUTF16, want: pos(1, 0)},
		{name: "cr line break", text: "a\rb", offset: 2, encoding: textpos.EncodingUTF16, want: pos(1, 0)},
		{name: "empty lines", text: "\n\n\nx", offset: 3, encoding: textpos.EncodingUTF16, want: pos(3, 0)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := textpos.NewMapper(tt.text, tt.encoding).Position(tt.offset)

			if err != nil {
				t.Fatalf("Position(%d) error: %v", tt.offset, err)
			}
			if got != tt.want {
				t.Errorf("Position(%d) = %+v, want %+v", tt.offset, got, tt.want)
			}
		})
	}
}

func TestPositionErrors(t *testing.T) {
	tests := []struct {
		name    string
		text    string
		offset  int
		wantErr error
	}{
		{name: "negative offset", text: "ab", offset: -1, wantErr: textpos.ErrOutOfRange},
		{name: "offset past the end", text: "ab", offset: 3, wantErr: textpos.ErrOutOfRange},
		{name: "offset past the end of empty text", text: "", offset: 1, wantErr: textpos.ErrOutOfRange},
		{name: "offset inside emoji", text: "a😀b", offset: 2, wantErr: textpos.ErrNotRuneBoundary},
		{name: "offset inside cyrillic letter", text: "я", offset: 1, wantErr: textpos.ErrNotRuneBoundary},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := textpos.NewMapper(tt.text, textpos.EncodingUTF16).Position(tt.offset)

			if !errors.Is(err, tt.wantErr) {
				t.Errorf("Position(%d) error = %v, want %v", tt.offset, err, tt.wantErr)
			}
		})
	}
}

func TestOffset(t *testing.T) {
	tests := []struct {
		name     string
		text     string
		position textpos.Position
		encoding textpos.Encoding
		want     int
	}{
		{name: "start of empty text", text: "", position: pos(0, 0), encoding: textpos.EncodingUTF16, want: 0},
		{name: "ascii second line", text: "ab\ncd", position: pos(1, 1), encoding: textpos.EncodingUTF16, want: 4},
		{name: "cyrillic in utf-16", text: "имя\nверсия", position: pos(1, 3), encoding: textpos.EncodingUTF16, want: 13},
		{name: "cyrillic in utf-8", text: "имя\nверсия", position: pos(1, 6), encoding: textpos.EncodingUTF8, want: 13},
		{name: "after emoji in utf-16", text: "a😀b", position: pos(0, 3), encoding: textpos.EncodingUTF16, want: 5},
		{name: "inside surrogate pair", text: "a😀b", position: pos(0, 2), encoding: textpos.EncodingUTF16, want: 1},
		{name: "inside utf-8 sequence", text: "a😀b", position: pos(0, 3), encoding: textpos.EncodingUTF8, want: 1},
		{name: "character past line end", text: "ab\ncd", position: pos(0, 10), encoding: textpos.EncodingUTF16, want: 2},
		{name: "character past line end in utf-8", text: "ab\ncd", position: pos(0, 10), encoding: textpos.EncodingUTF8, want: 2},
		{name: "character past crlf line end", text: "a\r\nb", position: pos(0, 5), encoding: textpos.EncodingUTF16, want: 1},
		{name: "character past cr line end", text: "a\rb", position: pos(0, 5), encoding: textpos.EncodingUTF16, want: 1},
		{name: "character past end of text", text: "ab\ncd", position: pos(1, 10), encoding: textpos.EncodingUTF16, want: 5},
		{name: "empty line after trailing newline", text: "a\n", position: pos(1, 0), encoding: textpos.EncodingUTF16, want: 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := textpos.NewMapper(tt.text, tt.encoding).Offset(tt.position)

			if err != nil {
				t.Fatalf("Offset(%+v) error: %v", tt.position, err)
			}
			if got != tt.want {
				t.Errorf("Offset(%+v) = %d, want %d", tt.position, got, tt.want)
			}
		})
	}
}

func TestOffsetErrors(t *testing.T) {
	tests := []struct {
		name     string
		text     string
		position textpos.Position
	}{
		{name: "line past the end", text: "a\nb", position: pos(2, 0)},
		{name: "negative line", text: "a", position: pos(-1, 0)},
		{name: "negative character", text: "a", position: pos(0, -1)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := textpos.NewMapper(tt.text, textpos.EncodingUTF16).Offset(tt.position)

			if !errors.Is(err, textpos.ErrOutOfRange) {
				t.Errorf("Offset(%+v) error = %v, want %v", tt.position, err, textpos.ErrOutOfRange)
			}
		})
	}
}

func TestRoundTrip(t *testing.T) {
	const text = "{\r\n  \"имя\": \"😀\",\r  \"b\": 1\n}\n"

	for _, encoding := range []textpos.Encoding{textpos.EncodingUTF8, textpos.EncodingUTF16} {
		t.Run(string(encoding), func(t *testing.T) {
			mapper := textpos.NewMapper(text, encoding)
			for offset := 0; offset <= len(text); offset++ {
				if offset < len(text) && !utf8.RuneStart(text[offset]) {
					continue
				}
				if offset > 0 && text[offset-1] == '\r' && offset < len(text) && text[offset] == '\n' {
					continue
				}
				position, err := mapper.Position(offset)
				if err != nil {
					t.Fatalf("Position(%d) error: %v", offset, err)
				}
				back, err := mapper.Offset(position)
				if err != nil {
					t.Fatalf("Offset(%+v) error: %v", position, err)
				}
				if back != offset {
					t.Errorf("offset %d → %+v → %d", offset, position, back)
				}
			}
		})
	}
}

func pos(line, character int) textpos.Position {
	return textpos.Position{Line: line, Character: character}
}
