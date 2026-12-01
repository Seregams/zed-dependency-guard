package jsonpos

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Parse reads a JSON document into values with byte ranges into text; the range of a string includes its
// quotes. Duplicate keys are kept. Invalid JSON is a *SyntaxError.
func Parse(text string) (Value, error) {
	base := 0
	if strings.HasPrefix(text, byteOrderMark) {
		base = len(byteOrderMark)
	}
	p := parser{
		decoder: jsontext.NewDecoder(strings.NewReader(text[base:]), jsontext.AllowDuplicateNames(true)),
		text:    text,
		base:    base,
	}

	root, err := p.value()
	if err != nil {
		return Value{}, err
	}
	if err := p.expectEnd(); err != nil {
		return Value{}, err
	}
	return root, nil
}

func (e *SyntaxError) Error() string {
	return fmt.Sprintf("invalid JSON at offset %d: %v", e.Offset, e.Err)
}

func (e *SyntaxError) Unwrap() error {
	return e.Err
}

func (p *parser) value() (Value, error) {
	switch p.decoder.PeekKind() {
	case '{':
		return p.object()
	case '[':
		return p.array()
	default:
		return p.scalar()
	}
}

func (p *parser) object() (Value, error) {
	open, err := p.delimiter()
	if err != nil {
		return Value{}, err
	}
	members := []Member{}
	for p.decoder.PeekKind() != '}' {
		key, err := p.scalar()
		if err != nil {
			return Value{}, err
		}
		value, err := p.value()
		if err != nil {
			return Value{}, err
		}
		members = append(members, Member{Key: key.Text, KeyRange: key.Range, Value: value})
	}
	closing, err := p.delimiter()
	if err != nil {
		return Value{}, err
	}
	return Value{Kind: KindObject, Range: Range{Start: open.Start, End: closing.End}, Members: members}, nil
}

func (p *parser) array() (Value, error) {
	open, err := p.delimiter()
	if err != nil {
		return Value{}, err
	}
	elements := []Value{}
	for p.decoder.PeekKind() != ']' {
		element, err := p.value()
		if err != nil {
			return Value{}, err
		}
		elements = append(elements, element)
	}
	closing, err := p.delimiter()
	if err != nil {
		return Value{}, err
	}
	return Value{Kind: KindArray, Range: Range{Start: open.Start, End: closing.End}, Elements: elements}, nil
}

func (p *parser) delimiter() (Range, error) {
	if _, err := p.decoder.ReadToken(); err != nil {
		return Range{}, p.syntaxError(err)
	}
	end := p.offset()
	return Range{Start: end - 1, End: end}, nil
}

func (p *parser) scalar() (Value, error) {
	raw, err := p.decoder.ReadValue()
	if err != nil {
		return Value{}, p.syntaxError(err)
	}
	end := p.offset()
	valueRange := Range{Start: end - len(raw), End: end}
	kind := scalarKinds[raw.Kind()]
	if kind != KindString {
		return Value{Kind: kind, Range: valueRange}, nil
	}

	text, err := jsontext.AppendUnquote(nil, raw)
	if err != nil {
		return Value{}, &SyntaxError{Offset: valueRange.Start, Err: err}
	}
	return Value{Kind: kind, Range: valueRange, Text: string(text)}, nil
}

func (p *parser) expectEnd() error {
	rest := strings.TrimLeft(p.text[p.offset():], whitespace)
	if rest == "" {
		return nil
	}
	return &SyntaxError{Offset: len(p.text) - len(rest), Err: errTrailingData}
}

func (p *parser) offset() int {
	return p.base + int(p.decoder.InputOffset())
}

func (p *parser) syntaxError(err error) error {
	var syntactic *jsontext.SyntacticError
	if errors.As(err, &syntactic) {
		return &SyntaxError{Offset: p.base + int(syntactic.ByteOffset), Err: syntactic.Err}
	}
	if errors.Is(err, io.EOF) {
		return &SyntaxError{Offset: len(p.text), Err: io.ErrUnexpectedEOF}
	}
	return fmt.Errorf("decode JSON at offset %d: %w", p.offset(), err)
}
