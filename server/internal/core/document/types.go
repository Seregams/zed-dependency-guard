package document

import "sync"

type Store struct {
	mu   sync.RWMutex
	docs map[string]Document
}

type Document struct {
	URI     string
	Version int32
	Text    string
}
