package textpos

import "errors"

var (
	ErrOutOfRange      = errors.New("position is outside the text")
	ErrNotRuneBoundary = errors.New("offset is inside a multi-byte character")
)
