package jsonpos

import "encoding/json/jsontext"

type Range struct {
	Start int
	End   int
}

type Value struct {
	Kind     Kind
	Range    Range
	Text     string
	Members  []Member
	Elements []Value
}

type Member struct {
	Key      string
	KeyRange Range
	Value    Value
}

type SyntaxError struct {
	Offset int
	Err    error
}

type parser struct {
	decoder *jsontext.Decoder
	text    string
	base    int
}
