package jsonpos_test

import (
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/shared/jsonpos"
)

const maxDepth = 10000

func mustParse(t *testing.T, text string) jsonpos.Value {
	t.Helper()
	root, err := jsonpos.Parse(text)
	if err != nil {
		t.Fatalf("Parse(%q) error = %v", text, err)
	}
	return root
}

func mustLookup(t *testing.T, value jsonpos.Value, key string) jsonpos.Value {
	t.Helper()
	got, ok := value.Lookup(key)
	if !ok {
		t.Fatalf("Lookup(%q) found nothing", key)
	}
	return got
}

func source(text string, r jsonpos.Range) string {
	return text[r.Start:r.End]
}
