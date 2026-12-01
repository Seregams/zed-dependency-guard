package document

import "errors"

var (
	ErrNotOpen      = errors.New("document is not open")
	ErrStaleVersion = errors.New("document version is not newer than the stored one")
)
