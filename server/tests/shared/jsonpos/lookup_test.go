package jsonpos_test

import "testing"

func TestLookupReturnsLastDuplicate(t *testing.T) {
	const text = `{"a": 1, "b": 2, "a": 3}`

	got := mustLookup(t, mustParse(t, text), "a")

	if src := source(text, got.Range); src != "3" {
		t.Errorf("Lookup returned %q, want the last duplicate %q", src, "3")
	}
}

func TestLookupFindsNothing(t *testing.T) {
	tests := []struct {
		name string
		text string
		key  string
	}{
		{name: "missing key", text: `{"a": 1}`, key: "b"},
		{name: "key only in nested object", text: `{"a": {"b": 1}}`, key: "b"},
		{name: "key differs in case", text: `{"Name": 1}`, key: "name"},
		{name: "array", text: `["a"]`, key: "a"},
		{name: "string", text: `"a"`, key: "a"},
		{name: "empty object", text: `{}`, key: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := mustParse(t, tt.text).Lookup(tt.key); ok {
				t.Errorf("Lookup(%q) = %+v, want nothing", tt.key, got)
			}
		})
	}
}
