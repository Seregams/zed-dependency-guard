package document

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
)

func NewStore() *Store {
	return &Store{docs: map[string]Document{}}
}

func (s *Store) Open(doc Document) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.docs[doc.URI] = doc
}

func (s *Store) Update(uri string, version int32, text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	current, ok := s.docs[uri]
	if !ok {
		return fmt.Errorf("update %s: %w", uri, ErrNotOpen)
	}
	if version <= current.Version {
		return fmt.Errorf("update %s to version %d, stored %d: %w", uri, version, current.Version, ErrStaleVersion)
	}
	s.docs[uri] = Document{URI: uri, Version: version, Text: text}
	return nil
}

func (s *Store) Close(uri string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.docs, uri)
}

func (s *Store) Get(uri string) (Document, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	doc, ok := s.docs[uri]
	return doc, ok
}

func (s *Store) List() []Document {
	s.mu.RLock()
	defer s.mu.RUnlock()
	docs := slices.AppendSeq(make([]Document, 0, len(s.docs)), maps.Values(s.docs))
	slices.SortFunc(docs, func(a, b Document) int { return cmp.Compare(a.URI, b.URI) })
	return docs
}
