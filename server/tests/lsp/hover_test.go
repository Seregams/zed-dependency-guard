package lsp_test

import (
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

const (
	hoverURI         = "file:///project/package.json"
	composerHoverURI = "file:///project/composer.json"
)

const hoverManifest = `{
  "name": "app",
  "dependencies": {
    "react": "^18.2.0",
    "lodash-v4": "npm:lodash@^4.17.21",
    "ui": "workspace:*",
    "repo": "user/repo",
    "local": "file:../lib",
    "tarball": "https://example.com/x.tgz",
    "catalog-dep": "catalog:"
  },
  "devDependencies": { "😀ё": "1.0.0", "typescript": "latest" }
}`

const composerHoverManifest = `{
  "require": {
    "php": ">=8.1",
    "ext-json": "*",
    "symfony/console": "^6.4",
    "acme/lib": "self.version"
  },
  "require-dev": { "phpunit/phpunit": "^10.5" }
}`

func TestHoverOverDependency(t *testing.T) {
	tests := []struct {
		name      string
		line      int
		character int
		want      string
		wantRange textRange
	}{
		{
			name: "name", line: 3, character: 6,
			want:      "`react` · `dependencies`\n\nVersion constraint `^18.2.0`",
			wantRange: rangeOf(3, 4, 3, 22),
		},
		{
			name: "opening quote of the name", line: 3, character: 4,
			want:      "`react` · `dependencies`\n\nVersion constraint `^18.2.0`",
			wantRange: rangeOf(3, 4, 3, 22),
		},
		{
			name: "separator", line: 3, character: 12,
			want:      "`react` · `dependencies`\n\nVersion constraint `^18.2.0`",
			wantRange: rangeOf(3, 4, 3, 22),
		},
		{
			name: "closing quote of the spec", line: 3, character: 21,
			want:      "`react` · `dependencies`\n\nVersion constraint `^18.2.0`",
			wantRange: rangeOf(3, 4, 3, 22),
		},
		{
			name: "alias", line: 4, character: 20,
			want:      "`lodash-v4` · `dependencies`\n\nAlias of `lodash`\n\nVersion constraint `^4.17.21`",
			wantRange: rangeOf(4, 4, 4, 38),
		},
		{
			name: "workspace", line: 5, character: 6,
			want:      "`ui` · `dependencies`\n\nWorkspace package",
			wantRange: rangeOf(5, 4, 5, 23),
		},
		{
			name: "git", line: 6, character: 6,
			want:      "`repo` · `dependencies`\n\nGit repository",
			wantRange: rangeOf(6, 4, 6, 23),
		},
		{
			name: "path", line: 7, character: 6,
			want:      "`local` · `dependencies`\n\nLocal path",
			wantRange: rangeOf(7, 4, 7, 26),
		},
		{
			name: "url", line: 8, character: 6,
			want:      "`tarball` · `dependencies`\n\nURL",
			wantRange: rangeOf(8, 4, 8, 42),
		},
		{
			name: "unsupported", line: 9, character: 6,
			want:      "`catalog-dep` · `dependencies`\n\nUnsupported spec",
			wantRange: rangeOf(9, 4, 9, 29),
		},
		{
			name: "tag after an emoji on the same line", line: 11, character: 40,
			want:      "`typescript` · `devDependencies`\n\nTag `latest`",
			wantRange: rangeOf(11, 39, 11, 61),
		},
		{
			name: "inside a surrogate pair", line: 11, character: 25,
			want:      "`😀ё` · `devDependencies`\n\nVersion constraint `1.0.0`",
			wantRange: rangeOf(11, 23, 11, 37),
		},
	}

	s := openForHover(t, lspclient.InitializeParams(), hoverManifest)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := s.hover(t, hoverURI, tt.line, tt.character)

			if !ok {
				t.Fatalf("hover at %d:%d = null, want %q", tt.line, tt.character, tt.want)
			}
			if got.Contents.Kind != "markdown" || got.Contents.Value != tt.want {
				t.Errorf("contents = %s %q, want markdown %q", got.Contents.Kind, got.Contents.Value, tt.want)
			}
			if got.Range != tt.wantRange {
				t.Errorf("range = %+v, want %+v", got.Range, tt.wantRange)
			}
		})
	}
}

func TestHoverOverComposerDependency(t *testing.T) {
	tests := []struct {
		name      string
		line      int
		character int
		want      string
		wantRange textRange
	}{
		{
			name: "platform", line: 2, character: 6,
			want:      "`php` · `require`\n\nPlatform requirement `>=8.1`",
			wantRange: rangeOf(2, 4, 2, 18),
		},
		{
			name: "extension", line: 3, character: 6,
			want:      "`ext-json` · `require`\n\nPlatform requirement `*`",
			wantRange: rangeOf(3, 4, 3, 19),
		},
		{
			name: "package", line: 4, character: 6,
			want:      "`symfony/console` · `require`\n\nVersion constraint `^6.4`",
			wantRange: rangeOf(4, 4, 4, 29),
		},
		{
			name: "self.version", line: 5, character: 6,
			want:      "`acme/lib` · `require`\n\nUnsupported spec",
			wantRange: rangeOf(5, 4, 5, 30),
		},
		{
			name: "dev package", line: 7, character: 20,
			want:      "`phpunit/phpunit` · `require-dev`\n\nVersion constraint `^10.5`",
			wantRange: rangeOf(7, 19, 7, 45),
		},
	}

	s := openForHoverAt(t, lspclient.InitializeParams(), composerHoverURI, composerHoverManifest)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := s.hover(t, composerHoverURI, tt.line, tt.character)

			if !ok {
				t.Fatalf("hover at %d:%d = null, want %q", tt.line, tt.character, tt.want)
			}
			if got.Contents.Value != tt.want || got.Range != tt.wantRange {
				t.Errorf("hover = %q at %+v, want %q at %+v", got.Contents.Value, got.Range, tt.want, tt.wantRange)
			}
		})
	}
}

func TestHoverShowsAbandonedPackage(t *testing.T) {
	manifest := `{
  "require": {
    "swiftmailer/swiftmailer": "^6.3",
    "fzaninotto/faker": "^1.9"
  }
}`
	registry := fakeRegistry{details: map[string]domain.PackageDetails{
		"swiftmailer/swiftmailer": {Description: "Swiftmailer", Abandoned: true, Replacement: "symfony/mailer"},
		"fzaninotto/faker":        {Abandoned: true},
	}}
	tests := []struct {
		name string
		line int
		want string
	}{
		{
			name: "with a replacement", line: 2,
			want: "`swiftmailer/swiftmailer` · `require`\n\nAbandoned: no longer maintained, use `symfony/mailer` instead\n\nSwiftmailer\n\nVersion constraint `^6.3`",
		},
		{
			name: "without a replacement", line: 3,
			want: "`fzaninotto/faker` · `require`\n\nAbandoned: no longer maintained\n\nVersion constraint `^1.9`",
		},
	}

	s := startSessionWith(t, sessionOptions{lookups: noLookups{}, registry: registry})
	s.mustCall(t, "initialize", lspclient.InitializeParams())
	s.mustNotify(t, "textDocument/didOpen", didOpen(composerHoverURI, 1, manifest).params)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := s.hover(t, composerHoverURI, tt.line, 6)

			if !ok || got.Contents.Value != tt.want {
				t.Errorf("hover = %q (found %v), want %q", got.Contents.Value, ok, tt.want)
			}
		})
	}
}

func TestHoverOutsideDependencies(t *testing.T) {
	tests := []struct {
		name      string
		line      int
		character int
	}{
		{name: "opening brace", line: 0, character: 0},
		{name: "other field", line: 1, character: 4},
		{name: "section key", line: 2, character: 6},
		{name: "indentation", line: 3, character: 2},
		{name: "comma after the spec", line: 3, character: 22},
		{name: "closing brace of the section", line: 10, character: 2},
		{name: "past the end of the line", line: 3, character: 200},
		{name: "past the last line", line: 99, character: 0},
	}

	s := openForHover(t, lspclient.InitializeParams(), hoverManifest)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := s.hover(t, hoverURI, tt.line, tt.character); ok {
				t.Errorf("hover at %d:%d = %q, want null", tt.line, tt.character, got.Contents.Value)
			}
		})
	}
}

func TestHoverWithUTF8Positions(t *testing.T) {
	params := lspclient.InitializeParams()
	params["capabilities"] = map[string]any{"general": map[string]any{"positionEncodings": []string{"utf-8"}}}
	s := openForHover(t, params, hoverManifest)

	got, ok := s.hover(t, hoverURI, 11, 43)

	if !ok || got.Range != rangeOf(11, 42, 11, 64) {
		t.Errorf("hover = %+v (found %v), want typescript at 11:42-11:64 in bytes", got, ok)
	}
	if got, ok := s.hover(t, hoverURI, 11, 40); ok {
		t.Errorf("hover at byte 40, the comma, = %q, want null", got.Contents.Value)
	}
}

func TestHoverFollowsDocumentChanges(t *testing.T) {
	tests := []struct {
		name    string
		changed string
		want    string
	}{
		{name: "new dependency", changed: `{"dependencies": {"vue": "^3.0.0"}}`, want: "`vue` · `dependencies`\n\nVersion constraint `^3.0.0`"},
		{name: "broken JSON", changed: `{"dependencies": {"vue": "^3.0.0"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := openForHover(t, lspclient.InitializeParams(), `{"dependencies": {"react": "^18.2.0"}}`)
			s.mustNotify(t, "textDocument/didChange", didChange(hoverURI, 2, tt.changed).params)

			got, ok := s.hover(t, hoverURI, 0, 20)

			if ok != (tt.want != "") || got.Contents.Value != tt.want {
				t.Errorf("hover = %q (found %v), want %q", got.Contents.Value, ok, tt.want)
			}
		})
	}
}

func TestHoverWithoutOpenDocument(t *testing.T) {
	tests := []struct {
		name   string
		notify []step
	}{
		{name: "never opened"},
		{name: "closed", notify: []step{didOpen(hoverURI, 1, `{"dependencies": {"react": "^18.2.0"}}`), didClose(hoverURI)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := startSession(t)
			s.mustCall(t, "initialize", lspclient.InitializeParams())
			for _, n := range tt.notify {
				s.mustNotify(t, n.method, n.params)
			}

			if got, ok := s.hover(t, hoverURI, 0, 20); ok {
				t.Errorf("hover = %q, want null", got.Contents.Value)
			}
		})
	}
}

func TestHoverInvalidParams(t *testing.T) {
	s := startSession(t)
	s.mustCall(t, "initialize", lspclient.InitializeParams())

	resp, err := s.client.Call("textDocument/hover", "not an object")

	if err != nil {
		t.Fatalf("call hover: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != codeInvalidParams {
		t.Errorf("response = %+v, want invalid params error", resp)
	}
}

func openForHover(t *testing.T, initialize map[string]any, text string) *session {
	t.Helper()
	return openForHoverAt(t, initialize, hoverURI, text)
}

// openForHoverAt opens text at uri in a session whose registry knows nothing, so a hover shows only what
// the manifest says about the dependency.
func openForHoverAt(t *testing.T, initialize map[string]any, uri, text string) *session {
	t.Helper()
	s := startSessionWith(t, sessionOptions{lookups: noLookups{}, registry: fakeRegistry{}})
	s.mustCall(t, "initialize", initialize)
	s.mustNotify(t, "textDocument/didOpen", didOpen(uri, 1, text).params)
	return s
}

func rangeOf(startLine, startCharacter, endLine, endCharacter int) textRange {
	return textRange{
		Start: textPosition{Line: startLine, Character: startCharacter},
		End:   textPosition{Line: endLine, Character: endCharacter},
	}
}
