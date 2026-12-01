package jsonpos

import (
	"encoding/json/jsontext"
	"errors"
)

const (
	byteOrderMark = "\uFEFF"
	whitespace    = " \t\r\n"
)

var errTrailingData = errors.New("unexpected data after top-level value")

var scalarKinds = map[jsontext.Kind]Kind{
	'"': KindString,
	'0': KindNumber,
	't': KindBool,
	'f': KindBool,
	'n': KindNull,
}
