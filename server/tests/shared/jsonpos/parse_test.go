package jsonpos_test

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/shared/jsonpos"
)

const manifest = `{
  "name": "app",
  "version": -1.5e+3,
  "private": true,
  "main": null,
  "files": ["dist", 2],
  "dependencies": { "left-pad": "^1.3.0" }
}`

func TestParseValueRanges(t *testing.T) {
	tests := []struct {
		key      string
		wantKind jsonpos.Kind
		want     string
	}{
		{key: "name", wantKind: jsonpos.KindString, want: `"app"`},
		{key: "version", wantKind: jsonpos.KindNumber, want: `-1.5e+3`},
		{key: "private", wantKind: jsonpos.KindBool, want: `true`},
		{key: "main", wantKind: jsonpos.KindNull, want: `null`},
		{key: "files", wantKind: jsonpos.KindArray, want: `["dist", 2]`},
		{key: "dependencies", wantKind: jsonpos.KindObject, want: `{ "left-pad": "^1.3.0" }`},
	}

	root := mustParse(t, manifest)
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			got := mustLookup(t, root, tt.key)

			if got.Kind != tt.wantKind {
				t.Errorf("kind = %s, want %s", got.Kind, tt.wantKind)
			}
			if src := source(manifest, got.Range); src != tt.want {
				t.Errorf("range covers %q, want %q", src, tt.want)
			}
		})
	}
}

func TestParseKeyRanges(t *testing.T) {
	root := mustParse(t, manifest)

	for _, member := range root.Members {
		t.Run(member.Key, func(t *testing.T) {
			want := `"` + member.Key + `"`
			if src := source(manifest, member.KeyRange); src != want {
				t.Errorf("key range covers %q, want %q", src, want)
			}
		})
	}
}

func TestParseNesting(t *testing.T) {
	const text = `{"a": {"b": [1, {"c": "d"}]}}`

	root := mustParse(t, text)
	got := mustLookup(t, mustLookup(t, mustLookup(t, root, "a"), "b").Elements[1], "c")

	if got.Text != "d" || source(text, got.Range) != `"d"` {
		t.Errorf("nested value = %q at %q, want %q at %q", got.Text, source(text, got.Range), "d", `"d"`)
	}
	if root.Range != (jsonpos.Range{Start: 0, End: len(text)}) {
		t.Errorf("root range = %+v, want the whole text", root.Range)
	}
}

func TestParseStringEscapes(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "quote", raw: `"say \"hi\""`, want: `say "hi"`},
		{name: "backslash and solidus", raw: `"a\\b\/c"`, want: `a\b/c`},
		{name: "control characters", raw: `"\b\f\n\r\t"`, want: "\b\f\n\r\t"},
		{name: "unicode escape", raw: `"\u0041\u00e9"`, want: "Aé"},
		{name: "uppercase hex", raw: `"\u00E9"`, want: "é"},
		{name: "surrogate pair", raw: `"\ud83d\ude00"`, want: "😀"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mustParse(t, tt.raw)

			if got.Kind != jsonpos.KindString || got.Text != tt.want {
				t.Errorf("value = %s %q, want string %q", got.Kind, got.Text, tt.want)
			}
			if got.Range != (jsonpos.Range{Start: 0, End: len(tt.raw)}) {
				t.Errorf("range = %+v, want the whole raw string with quotes", got.Range)
			}
		})
	}
}

func TestParseEscapedKey(t *testing.T) {
	const text = `{"\u006eame": "app"}`

	root := mustParse(t, text)

	member := root.Members[0]
	if member.Key != "name" || source(text, member.KeyRange) != `"\u006eame"` {
		t.Errorf("key = %q at %q, want %q at the raw escaped key", member.Key, source(text, member.KeyRange), "name")
	}
	if src := source(text, mustLookup(t, root, "name").Range); src != `"app"` {
		t.Errorf("value range covers %q, want %q", src, `"app"`)
	}
}

func TestParseUnicodeRangesInBytes(t *testing.T) {
	const text = `{"имя": "😀", "k": "кириллица"}`

	root := mustParse(t, text)

	want := []jsonpos.Range{{Start: 1, End: 9}, {Start: 11, End: 17}, {Start: 19, End: 22}, {Start: 24, End: 44}}
	got := []jsonpos.Range{
		root.Members[0].KeyRange, root.Members[0].Value.Range,
		root.Members[1].KeyRange, root.Members[1].Value.Range,
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("range %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if root.Range != (jsonpos.Range{Start: 0, End: 45}) {
		t.Errorf("root range = %+v, want 0..45", root.Range)
	}
}

func TestParseSkipsByteOrderMark(t *testing.T) {
	const text = "\uFEFF{\"a\": 1}"

	root := mustParse(t, text)

	if root.Range != (jsonpos.Range{Start: 3, End: 11}) {
		t.Errorf("root range = %+v, want 3..11", root.Range)
	}
	if got := root.Members[0].KeyRange; got != (jsonpos.Range{Start: 4, End: 7}) {
		t.Errorf("key range = %+v, want 4..7", got)
	}
	if got := mustLookup(t, root, "a").Range; got != (jsonpos.Range{Start: 9, End: 10}) {
		t.Errorf("value range = %+v, want 9..10", got)
	}
}

func TestParseKeepsDuplicateKeys(t *testing.T) {
	const text = `{"a": 1, "b": 2, "a": 3}`

	root := mustParse(t, text)

	var keys []string
	for _, member := range root.Members {
		keys = append(keys, member.Key)
	}
	if strings.Join(keys, ",") != "a,b,a" {
		t.Errorf("keys = %v, want [a b a] in source order", keys)
	}
}

func TestParseEmptyContainers(t *testing.T) {
	tests := []struct {
		name     string
		text     string
		wantKind jsonpos.Kind
	}{
		{name: "object", text: `{}`, wantKind: jsonpos.KindObject},
		{name: "object with whitespace", text: "{ \n }", wantKind: jsonpos.KindObject},
		{name: "array", text: `[]`, wantKind: jsonpos.KindArray},
		{name: "array with whitespace", text: "[\t]", wantKind: jsonpos.KindArray},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mustParse(t, tt.text)

			if got.Kind != tt.wantKind || len(got.Members) != 0 || len(got.Elements) != 0 {
				t.Errorf("value = %s with %d members and %d elements, want empty %s",
					got.Kind, len(got.Members), len(got.Elements), tt.wantKind)
			}
			if got.Range != (jsonpos.Range{Start: 0, End: len(tt.text)}) {
				t.Errorf("range = %+v, want the whole text", got.Range)
			}
		})
	}
}

func TestParseNestedEmptyContainers(t *testing.T) {
	const text = `{"a": {}, "b": []}`

	root := mustParse(t, text)

	if src := source(text, mustLookup(t, root, "a").Range); src != `{}` {
		t.Errorf("empty object range covers %q, want %q", src, `{}`)
	}
	if src := source(text, mustLookup(t, root, "b").Range); src != `[]` {
		t.Errorf("empty array range covers %q, want %q", src, `[]`)
	}
}

func TestParseDepthLimit(t *testing.T) {
	tests := []struct {
		name    string
		depth   int
		wantErr bool
	}{
		{name: "at the limit", depth: maxDepth},
		{name: "over the limit", depth: maxDepth + 1, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			text := strings.Repeat("[", tt.depth) + strings.Repeat("]", tt.depth)

			_, err := jsonpos.Parse(text)

			if (err != nil) != tt.wantErr {
				t.Fatalf("Parse error = %v, want error %v", err, tt.wantErr)
			}
			var syntaxErr *jsonpos.SyntaxError
			if tt.wantErr && (!errors.As(err, &syntaxErr) || syntaxErr.Offset != maxDepth) {
				t.Errorf("error = %v, want *SyntaxError at offset %d", err, maxDepth)
			}
		})
	}
}

func TestParseSyntaxErrors(t *testing.T) {
	tests := []struct {
		name       string
		text       string
		wantOffset int
	}{
		{name: "empty", text: ``, wantOffset: 0},
		{name: "only whitespace", text: "  \n", wantOffset: 3},
		{name: "only byte order mark", text: "\uFEFF", wantOffset: 3},
		{name: "unclosed object", text: `{`, wantOffset: 1},
		{name: "key without value", text: `{"a"`, wantOffset: 4},
		{name: "missing value", text: `{"a":}`, wantOffset: 5},
		{name: "trailing comma", text: `{"a":1,}`, wantOffset: 6},
		{name: "missing comma", text: `[1 2]`, wantOffset: 3},
		{name: "single quotes", text: `{'a':1}`, wantOffset: 1},
		{name: "comment", text: "// c\n{}", wantOffset: 0},
		{name: "data after value", text: `{"a":1}x`, wantOffset: 7},
		{name: "second value", text: `{} {}`, wantOffset: 3},
		{name: "leading zero", text: `01`, wantOffset: 1},
		{name: "incomplete number", text: `1.`, wantOffset: 0},
		{name: "truncated literal", text: `tru`, wantOffset: 3},
		{name: "invalid escape", text: `"a\x"`, wantOffset: 2},
		{name: "raw control character", text: "\"a\nb\"", wantOffset: 2},
		{name: "unpaired surrogate", text: `"\ud83d"`, wantOffset: 1},
		{name: "invalid UTF-8", text: "\"\xff\"", wantOffset: 1},
		{name: "offset after byte order mark", text: "\uFEFF{\"a\":}", wantOffset: 8},
		{name: "second byte order mark", text: "\uFEFF\uFEFF{}", wantOffset: 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := jsonpos.Parse(tt.text)

			var syntaxErr *jsonpos.SyntaxError
			if !errors.As(err, &syntaxErr) {
				t.Fatalf("Parse(%q) error = %v, want *SyntaxError", tt.text, err)
			}
			if syntaxErr.Offset != tt.wantOffset {
				t.Errorf("offset = %d, want %d (%v)", syntaxErr.Offset, tt.wantOffset, err)
			}
		})
	}
}

func TestSyntaxErrorMessageNamesOffset(t *testing.T) {
	_, err := jsonpos.Parse(`{"a":}`)

	if err == nil || !strings.Contains(err.Error(), "offset 5") {
		t.Errorf("error = %v, want a message with offset 5", err)
	}
}

func TestSyntaxErrorKeepsCause(t *testing.T) {
	_, err := jsonpos.Parse(`{"a"`)

	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("error = %v, want it to wrap io.ErrUnexpectedEOF", err)
	}
}
