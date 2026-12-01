package document_test

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/document"
)

func TestStoreUpdate(t *testing.T) {
	const uri = "file:///project/package.json"

	tests := []struct {
		name    string
		open    bool
		version int32
		wantErr error
		want    document.Document
	}{
		{name: "newer version", open: true, version: 3, want: document.Document{URI: uri, Version: 3, Text: "new"}},
		{name: "same version", open: true, version: 2, wantErr: document.ErrStaleVersion, want: document.Document{URI: uri, Version: 2, Text: "old"}},
		{name: "older version", open: true, version: 1, wantErr: document.ErrStaleVersion, want: document.Document{URI: uri, Version: 2, Text: "old"}},
		{name: "document not open", version: 3, wantErr: document.ErrNotOpen},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := document.NewStore()
			if tt.open {
				store.Open(document.Document{URI: uri, Version: 2, Text: "old"})
			}

			err := store.Update(uri, tt.version, "new")

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Update error = %v, want %v", err, tt.wantErr)
			}
			got, _ := store.Get(uri)
			if got != tt.want {
				t.Errorf("document = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestStoreOpenReplacesDocument(t *testing.T) {
	store := document.NewStore()
	store.Open(document.Document{URI: "file:///a", Version: 7, Text: "first"})

	store.Open(document.Document{URI: "file:///a", Version: 1, Text: "second"})

	got, ok := store.Get("file:///a")
	if !ok || got.Version != 1 || got.Text != "second" {
		t.Errorf("document = %+v (ok=%v), want the reopened version", got, ok)
	}
}

func TestStoreClose(t *testing.T) {
	store := document.NewStore()
	store.Open(document.Document{URI: "file:///a", Version: 1})

	store.Close("file:///a")
	store.Close("file:///never-opened")

	if _, ok := store.Get("file:///a"); ok {
		t.Error("closed document is still stored")
	}
}

func TestStoreConcurrentAccess(t *testing.T) {
	store := document.NewStore()
	var wg sync.WaitGroup

	for i := range 20 {
		uri := fmt.Sprintf("file:///doc-%d", i%4)
		wg.Go(func() {
			store.Open(document.Document{URI: uri, Version: 1})
			err := store.Update(uri, int32(i+2), "text")
			if err != nil && !errors.Is(err, document.ErrNotOpen) && !errors.Is(err, document.ErrStaleVersion) {
				t.Errorf("Update: unexpected error %v", err)
			}
			store.Get(uri)
			store.Close(uri)
		})
	}
	wg.Wait()
}

func TestStoreList(t *testing.T) {
	tests := []struct {
		name string
		open []string
		want []string
	}{
		{name: "nothing open", open: []string{}, want: []string{}},
		{name: "ordered by URI", open: []string{"file:///b/package.json", "file:///a/composer.json", "file:///a/package.json"},
			want: []string{"file:///a/composer.json", "file:///a/package.json", "file:///b/package.json"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := document.NewStore()
			for _, uri := range tt.open {
				store.Open(document.Document{URI: uri, Version: 1})
			}

			got := []string{}
			for _, doc := range store.List() {
				got = append(got, doc.URI)
			}

			if !slices.Equal(got, tt.want) {
				t.Errorf("List = %v, want %v", got, tt.want)
			}
			if store.List() == nil {
				t.Error("List = nil, want an empty slice")
			}
		})
	}
}
