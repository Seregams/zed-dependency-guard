package lsp_test

import (
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/document"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

func TestDocumentSync(t *testing.T) {
	const (
		packageJSON   = "file:///project/package.json"
		composerJSON  = "file:///project/composer.json"
		nestedJSON    = "file:///project/packages/app/package.json"
		tsconfigJSON  = "file:///project/tsconfig.json"
		installedJSON = "file:///project/node_modules/react/package.json"
	)

	tests := []struct {
		name   string
		notify []step
		uri    string
		want   document.Document
		wantOK bool
	}{
		{
			name:   "opens package.json",
			notify: []step{didOpen(packageJSON, 1, `{}`)},
			uri:    packageJSON,
			want:   document.Document{URI: packageJSON, Version: 1, Text: `{}`},
			wantOK: true,
		},
		{
			name:   "opens composer.json",
			notify: []step{didOpen(composerJSON, 3, `{"require":{}}`)},
			uri:    composerJSON,
			want:   document.Document{URI: composerJSON, Version: 3, Text: `{"require":{}}`},
			wantOK: true,
		},
		{
			name:   "opens package.json in a nested folder",
			notify: []step{didOpen(nestedJSON, 1, `{}`)},
			uri:    nestedJSON,
			want:   document.Document{URI: nestedJSON, Version: 1, Text: `{}`},
			wantOK: true,
		},
		{
			name:   "ignores package.json inside node_modules",
			notify: []step{didOpen(installedJSON, 1, `{}`)},
			uri:    installedJSON,
		},
		{
			name:   "ignores other JSON files",
			notify: []step{didOpen(tsconfigJSON, 1, `{}`)},
			uri:    tsconfigJSON,
		},
		{
			name:   "applies a newer full change",
			notify: []step{didOpen(packageJSON, 1, `{}`), didChange(packageJSON, 2, `{"name":"app"}`)},
			uri:    packageJSON,
			want:   document.Document{URI: packageJSON, Version: 2, Text: `{"name":"app"}`},
			wantOK: true,
		},
		{
			name: "takes the last of several full changes",
			notify: []step{
				didOpen(packageJSON, 1, `{}`),
				{method: "textDocument/didChange", params: changeParams(packageJSON, 2,
					map[string]any{"text": `{"name":"first"}`},
					map[string]any{"text": `{"name":"last"}`},
				)},
			},
			uri:    packageJSON,
			want:   document.Document{URI: packageJSON, Version: 2, Text: `{"name":"last"}`},
			wantOK: true,
		},
		{
			name:   "ignores an older version",
			notify: []step{didOpen(packageJSON, 5, `{}`), didChange(packageJSON, 4, `{"name":"old"}`)},
			uri:    packageJSON,
			want:   document.Document{URI: packageJSON, Version: 5, Text: `{}`},
			wantOK: true,
		},
		{
			name:   "ignores the same version",
			notify: []step{didOpen(packageJSON, 5, `{}`), didChange(packageJSON, 5, `{"name":"same"}`)},
			uri:    packageJSON,
			want:   document.Document{URI: packageJSON, Version: 5, Text: `{}`},
			wantOK: true,
		},
		{
			name: "ignores an incremental change",
			notify: []step{
				didOpen(packageJSON, 1, `{}`),
				{method: "textDocument/didChange", params: changeParams(packageJSON, 2, map[string]any{
					"range": map[string]any{
						"start": map[string]any{"line": 0, "character": 1},
						"end":   map[string]any{"line": 0, "character": 1},
					},
					"text": `"name":"app"`,
				})},
			},
			uri:    packageJSON,
			want:   document.Document{URI: packageJSON, Version: 1, Text: `{}`},
			wantOK: true,
		},
		{
			name:   "ignores a change for a document that is not open",
			notify: []step{didChange(packageJSON, 2, `{}`)},
			uri:    packageJSON,
		},
		{
			name:   "forgets a closed document",
			notify: []step{didOpen(packageJSON, 1, `{}`), didClose(packageJSON)},
			uri:    packageJSON,
		},
		{
			name: "survives invalid params",
			notify: []step{
				{method: "textDocument/didOpen", params: "not an object"},
				didOpen(packageJSON, 1, `{}`),
			},
			uri:    packageJSON,
			want:   document.Document{URI: packageJSON, Version: 1, Text: `{}`},
			wantOK: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := startSession(t)
			s.mustCall(t, "initialize", lspclient.InitializeParams())
			for _, n := range tt.notify {
				s.mustNotify(t, n.method, n.params)
			}
			s.waitProcessed(t)

			got, ok := s.documents.Get(tt.uri)

			if ok != tt.wantOK {
				t.Fatalf("document stored = %v, want %v", ok, tt.wantOK)
			}
			if got != tt.want {
				t.Errorf("document = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestDocumentOpenBeforeInitializeIsIgnored(t *testing.T) {
	const uri = "file:///project/package.json"
	s := startSession(t)

	s.mustNotify(t, "textDocument/didOpen", didOpen(uri, 1, `{}`).params)
	s.mustCall(t, "initialize", lspclient.InitializeParams())
	s.waitProcessed(t)

	if _, ok := s.documents.Get(uri); ok {
		t.Error("document opened before initialize was stored")
	}
}

func didOpen(uri string, version int, text string) step {
	return step{method: "textDocument/didOpen", params: map[string]any{
		"textDocument": map[string]any{"uri": uri, "languageId": "json", "version": version, "text": text},
	}}
}

func didChange(uri string, version int, text string) step {
	return step{method: "textDocument/didChange", params: changeParams(uri, version, map[string]any{"text": text})}
}

func didClose(uri string) step {
	return step{method: "textDocument/didClose", params: map[string]any{
		"textDocument": map[string]any{"uri": uri},
	}}
}

func changeParams(uri string, version int, changes ...map[string]any) map[string]any {
	return map[string]any{
		"textDocument":   map[string]any{"uri": uri, "version": version},
		"contentChanges": changes,
	}
}
