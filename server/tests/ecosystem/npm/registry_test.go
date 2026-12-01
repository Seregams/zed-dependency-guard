package npm_test

import (
	"errors"
	"log/slog"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/npm"
	"github.com/Seregams/zed-dependency-guard/server/internal/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/registryserver"
)

func TestFetchMetadataReadsRegistryDocument(t *testing.T) {
	tests := []struct {
		name    string
		pkg     string
		body    string
		wantURI string
		want    domain.PackageMetadata
	}{
		{
			name:    "abbreviated document",
			pkg:     "is-number",
			body:    registryFixture(t, "is-number.json"),
			wantURI: "/is-number",
			want: domain.PackageMetadata{
				Versions:   []string{"0.1.0", "6.0.0", "7.0.0"},
				Deprecated: []string{},
				Tags:       map[string]string{"latest": "7.0.0"},
			},
		},
		{
			name:    "scoped package",
			pkg:     "@sindresorhus/slugify",
			body:    registryFixture(t, "sindresorhus-slugify.json"),
			wantURI: "/@sindresorhus%2fslugify",
			want: domain.PackageMetadata{
				Versions:   []string{"2.2.1", "3.0.0", "3.0.1"},
				Deprecated: []string{},
				Tags:       map[string]string{"latest": "3.0.1"},
			},
		},
		{
			name:    "full document from a registry without the abbreviated format",
			pkg:     "is-number",
			body:    registryFixture(t, "is-number.full.json"),
			wantURI: "/is-number",
			want: domain.PackageMetadata{
				Versions:   []string{"0.1.0", "6.0.0", "7.0.0"},
				Deprecated: []string{},
				Tags:       map[string]string{"latest": "7.0.0"},
			},
		},
		{
			name:    "several dist-tags, pre-release and deprecated versions",
			pkg:     "example",
			body:    registryFixture(t, "dist-tags.json"),
			wantURI: "/example",
			want: domain.PackageMetadata{
				Versions:   []string{"1.9.9", "2.0.0", "2.1.0", "3.0.0-rc.1"},
				Deprecated: []string{"2.0.0"},
				Tags:       map[string]string{"latest": "2.1.0", "next": "3.0.0-rc.1", "legacy": "1.9.9"},
			},
		},
		{
			name:    "deprecation withdrawn with an empty message",
			pkg:     "example",
			body:    `{"versions":{"1.0.0":{"deprecated":"use 2.x"},"2.0.0":{"deprecated":""},"3.0.0":{}}}`,
			wantURI: "/example",
			want: domain.PackageMetadata{
				Versions:   []string{"1.0.0", "2.0.0", "3.0.0"},
				Deprecated: []string{"1.0.0"},
				Tags:       map[string]string{},
			},
		},
		{
			name:    "no versions and no dist-tags",
			pkg:     "unpublished",
			body:    `{"name":"unpublished"}`,
			wantURI: "/unpublished",
			want:    domain.PackageMetadata{Versions: []string{}, Deprecated: []string{}, Tags: map[string]string{}},
		},
		{
			name:    "null versions and dist-tags",
			pkg:     "unpublished",
			body:    `{"name":"unpublished","dist-tags":null,"versions":null}`,
			wantURI: "/unpublished",
			want:    domain.PackageMetadata{Versions: []string{}, Deprecated: []string{}, Tags: map[string]string{}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := registryserver.Start(t, http.StatusOK, tt.body)

			got, err := newRegistry(server.URL).FetchMetadata(t.Context(), npmPackage(tt.pkg))
			if err != nil {
				t.Fatalf("FetchMetadata error = %v", err)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("FetchMetadata = %#v, want %#v", got, tt.want)
			}
			if uri := server.OnlyRequest(t).URI; uri != tt.wantURI {
				t.Errorf("request URI = %q, want %q", uri, tt.wantURI)
			}
		})
	}
}

func TestFetchMetadataAsksForAbbreviatedDocument(t *testing.T) {
	server := registryserver.Start(t, http.StatusOK, registryFixture(t, "is-number.json"))

	if _, err := newRegistry(server.URL).FetchMetadata(t.Context(), npmPackage("is-number")); err != nil {
		t.Fatalf("FetchMetadata error = %v", err)
	}

	if accept := server.OnlyRequest(t).Accept; accept != npmAccept {
		t.Errorf("Accept = %q, want %q", accept, npmAccept)
	}
}

func TestFetchMetadataAnswersRepeatedCallsFromCache(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		wantClass error
	}{
		{name: "metadata", status: http.StatusOK, body: registryFixture(t, "is-number.json")},
		{name: "not found", status: http.StatusNotFound, body: `{"error":"Not found"}`, wantClass: domain.ErrNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := registryserver.Start(t, tt.status, tt.body)
			registry := newRegistry(server.URL)

			first, firstErr := registry.FetchMetadata(t.Context(), npmPackage("is-number"))
			second, secondErr := registry.FetchMetadata(t.Context(), npmPackage("is-number"))

			if !errors.Is(firstErr, tt.wantClass) || !errors.Is(secondErr, tt.wantClass) {
				t.Fatalf("FetchMetadata errors = %v, %v, want %v", firstErr, secondErr, tt.wantClass)
			}
			if !reflect.DeepEqual(first, second) {
				t.Errorf("second answer %#v differs from the first %#v", second, first)
			}
			server.OnlyRequest(t)
		})
	}
}

func TestFetchDetailsReadsFullDocument(t *testing.T) {
	tests := []struct {
		name string
		pkg  string
		body string
		want domain.PackageDetails
	}{
		{
			name: "full document",
			pkg:  "is-number",
			body: registryFixture(t, "is-number.full.json"),
			want: domain.PackageDetails{
				Description: "Returns true if a number or string value is a finite number. Useful for regex matches, parsing, user input, etc.",
				Homepage:    "https://github.com/jonschlinkert/is-number",
				Page:        testPageURL + "is-number",
				Published: map[string]time.Time{
					"0.1.0": time.Date(2014, time.September, 22, 1, 58, 51, 592_000_000, time.UTC),
					"6.0.0": time.Date(2018, time.March, 31, 17, 2, 39, 953_000_000, time.UTC),
					"7.0.0": time.Date(2018, time.July, 4, 15, 8, 58, 238_000_000, time.UTC),
				},
			},
		},
		{
			name: "scoped package keeps its scope in the page",
			pkg:  "@types/node",
			body: `{"description":"  TypeScript definitions for node  "}`,
			want: domain.PackageDetails{
				Description: "TypeScript definitions for node",
				Page:        testPageURL + "@types/node",
				Published:   map[string]time.Time{},
			},
		},
		{
			name: "unpublished package",
			pkg:  "gone",
			body: `{"time":{"created":"2020-01-01T00:00:00.000Z","modified":"2021-01-01T00:00:00.000Z","unpublished":{"time":"2021-01-01T00:00:00.000Z","versions":["1.0.0"]}}}`,
			want: domain.PackageDetails{Page: testPageURL + "gone", Published: map[string]time.Time{}},
		},
		{
			name: "time that is not RFC 3339",
			pkg:  "odd",
			body: `{"time":{"1.0.0":"yesterday","2.0.0":"2026-10-27T10:00:00Z","3.0.0":42}}`,
			want: domain.PackageDetails{
				Page:      testPageURL + "odd",
				Published: map[string]time.Time{"2.0.0": time.Date(2026, time.October, 27, 10, 0, 0, 0, time.UTC)},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := registryserver.Start(t, http.StatusOK, tt.body)

			got, err := newRegistry(server.URL).FetchDetails(t.Context(), npmPackage(tt.pkg))
			if err != nil {
				t.Fatalf("FetchDetails error = %v", err)
			}

			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("FetchDetails = %#v, want %#v", got, tt.want)
			}
			if accept := server.OnlyRequest(t).Accept; accept != "application/json" {
				t.Errorf("Accept = %q, want the full document", accept)
			}
		})
	}
}

func TestFetchDetailsWithoutPageURL(t *testing.T) {
	server := registryserver.Start(t, http.StatusOK, `{"description":"private"}`)
	registry := npm.NewRegistry(npm.RegistryConfig{
		Client:   httpclient.New(httpclient.DefaultConfig(testUserAgent, slog.New(slog.DiscardHandler))),
		BaseURL:  server.URL,
		Metadata: cache.New[domain.PackageMetadata](cache.DefaultConfig()),
		Details:  cache.New[domain.PackageDetails](cache.DefaultConfig()),
	})

	got, err := registry.FetchDetails(t.Context(), npmPackage("@acme/private"))
	if err != nil {
		t.Fatalf("FetchDetails error = %v", err)
	}

	if got.Page != "" {
		t.Errorf("Page = %q, want none for a registry without a web page", got.Page)
	}
}

func TestFetchDetailsReportsFailures(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		wantClass error
	}{
		{name: "404", status: http.StatusNotFound, body: `{"error":"Not found"}`, wantClass: domain.ErrNotFound},
		{name: "truncated JSON", status: http.StatusOK, body: `{"description":`, wantClass: domain.ErrParse},
		{name: "homepage that is not a string", status: http.StatusOK, body: `{"homepage":{"url":"x"}}`, wantClass: domain.ErrParse},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := registryserver.Start(t, tt.status, tt.body)

			_, err := newRegistry(server.URL).FetchDetails(t.Context(), npmPackage("@acme/private"))

			if !errors.Is(err, tt.wantClass) {
				t.Fatalf("FetchDetails error = %v, want %v", err, tt.wantClass)
			}
			if !strings.Contains(err.Error(), "@acme/private") {
				t.Errorf("error %q does not name the package", err)
			}
		})
	}
}

func TestFetchDetailsAnswersRepeatedCallsFromCache(t *testing.T) {
	server := registryserver.Start(t, http.StatusOK, registryFixture(t, "is-number.full.json"))
	registry := newRegistry(server.URL)

	for range 2 {
		if _, err := registry.FetchDetails(t.Context(), npmPackage("is-number")); err != nil {
			t.Fatalf("FetchDetails error = %v", err)
		}
	}

	server.OnlyRequest(t)
}

func TestFetchMetadataBuildsPackageURL(t *testing.T) {
	tests := []struct {
		name     string
		basePath string
		pkg      string
		wantURI  string
	}{
		{name: "registry root", basePath: "", pkg: "react", wantURI: "/react"},
		{name: "registry root with slash", basePath: "/", pkg: "react", wantURI: "/react"},
		{name: "registry under a path", basePath: "/api/npm/npm-remote", pkg: "react", wantURI: "/api/npm/npm-remote/react"},
		{name: "registry under a path with slash", basePath: "/api/npm/npm-remote/", pkg: "@types/node", wantURI: "/api/npm/npm-remote/@types%2fnode"},
		{name: "scoped package", basePath: "", pkg: "@types/node", wantURI: "/@types%2fnode"},
		{name: "path traversal stays one segment", basePath: "", pkg: "../admin", wantURI: "/..%2fadmin"},
		{name: "characters outside a path segment", basePath: "", pkg: "a b?c#d", wantURI: "/a%20b%3Fc%23d"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := registryserver.Start(t, http.StatusOK, `{}`)

			if _, err := newRegistry(server.URL+tt.basePath).FetchMetadata(t.Context(), npmPackage(tt.pkg)); err != nil {
				t.Fatalf("FetchMetadata error = %v", err)
			}

			if uri := server.OnlyRequest(t).URI; uri != tt.wantURI {
				t.Errorf("request URI = %q, want %q", uri, tt.wantURI)
			}
		})
	}
}

func TestFetchMetadataReportsFailures(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		wantClass error
	}{
		{name: "404", status: http.StatusNotFound, body: `{"error":"Not found"}`, wantClass: domain.ErrNotFound},
		{name: "401", status: http.StatusUnauthorized, body: `{"error":"authentication required"}`, wantClass: domain.ErrUnauthorized},
		{name: "truncated JSON", status: http.StatusOK, body: `{"versions":{"1.0.0":`, wantClass: domain.ErrParse},
		{name: "JSON array", status: http.StatusOK, body: `[]`, wantClass: domain.ErrParse},
		{name: "versions as an array", status: http.StatusOK, body: `{"versions":["1.0.0"]}`, wantClass: domain.ErrParse},
		{name: "dist-tag that is not a string", status: http.StatusOK, body: `{"dist-tags":{"latest":1}}`, wantClass: domain.ErrParse},
		{name: "HTML instead of JSON", status: http.StatusOK, body: `<html>proxy login</html>`, wantClass: domain.ErrParse},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := registryserver.Start(t, tt.status, tt.body)

			_, err := newRegistry(server.URL).FetchMetadata(t.Context(), npmPackage("@acme/private"))

			if !errors.Is(err, tt.wantClass) {
				t.Fatalf("FetchMetadata error = %v, want %v", err, tt.wantClass)
			}
			if !strings.Contains(err.Error(), "@acme/private") {
				t.Errorf("error %q does not name the package", err)
			}
		})
	}
}

func newRegistry(baseURL string) *npm.Registry {
	return npm.NewRegistry(npm.RegistryConfig{
		Client:   httpclient.New(httpclient.DefaultConfig(testUserAgent, slog.New(slog.DiscardHandler))),
		BaseURL:  baseURL,
		PageURL:  testPageURL,
		Metadata: cache.New[domain.PackageMetadata](cache.DefaultConfig()),
		Details:  cache.New[domain.PackageDetails](cache.DefaultConfig()),
	})
}

func npmPackage(name string) domain.Package {
	return domain.Package{Ecosystem: npm.Ecosystem, Name: name}
}

func registryFixture(t *testing.T, name string) string {
	t.Helper()
	return readFixture(t, filepath.Join(registryFixtures, name))
}
