package composer_test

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
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/composer"
	"github.com/Seregams/zed-dependency-guard/server/internal/httpclient"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/registryserver"
)

func TestFetchMetadataReadsPackagistReleases(t *testing.T) {
	tests := []struct {
		name    string
		pkg     string
		body    string
		wantURI string
		want    []string
	}{
		{
			name:    "tags with a v",
			pkg:     "swiftmailer/swiftmailer",
			body:    registryFixture(t, "swiftmailer-swiftmailer.json"),
			wantURI: "/p2/swiftmailer/swiftmailer.json",
			want:    []string{"6.2.5", "6.2.6", "6.2.7", "6.3.0"},
		},
		{
			name:    "tags without a v",
			pkg:     "monolog/monolog",
			body:    registryFixture(t, "monolog-monolog.json"),
			wantURI: "/p2/monolog/monolog.json",
			want:    []string{"3.11.0", "3.12.0", "3.12.1"},
		},
		{
			name:    "pre-releases",
			pkg:     "symfony/console",
			body:    registryFixture(t, "symfony-console.json"),
			wantURI: "/p2/symfony/console.json",
			want: []string{
				"8.0.0", "8.0.0-RC2", "8.0.0-RC3", "8.0.1", "8.0.11", "8.0.13", "8.0.14", "8.0.15", "8.0.3", "8.0.4",
				"8.0.6", "8.0.7", "8.0.8", "8.0.9", "8.1.0", "8.1.0-BETA1", "8.1.0-BETA2", "8.1.0-BETA3", "8.1.0-RC1",
				"8.1.1", "8.1.10", "8.1.11", "8.1.2", "8.1.4", "8.1.5", "8.1.6", "8.1.7", "8.1.8", "8.1.9", "8.2.0-BETA1",
			},
		},
		{
			name:    "one version written with and without a v",
			pkg:     "acme/lib",
			body:    `{"minified":"composer/2.0","packages":{"acme/lib":[{"version":"v1.0.0"},{"version":"1.0.0"},{"version":"V0.9.0"}]}}`,
			wantURI: "/p2/acme/lib.json",
			want:    []string{"0.9.0", "1.0.0"},
		},
		{
			name:    "a v that does not start a number",
			pkg:     "acme/lib",
			body:    `{"packages":{"acme/lib":[{"version":"v"},{"version":"vnext"}]}}`,
			wantURI: "/p2/acme/lib.json",
			want:    []string{"v", "vnext"},
		},
		{
			name:    "no releases",
			pkg:     "acme/lib",
			body:    `{"minified":"composer/2.0","packages":{"acme/lib":[]}}`,
			wantURI: "/p2/acme/lib.json",
			want:    []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := registryserver.Start(t, http.StatusOK, tt.body)

			got, err := newRegistry(server.URL).FetchMetadata(t.Context(), composerPackage(tt.pkg))
			if err != nil {
				t.Fatalf("FetchMetadata error = %v", err)
			}

			want := domain.PackageMetadata{Versions: tt.want, Deprecated: []string{}, Tags: map[string]string{}}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("FetchMetadata = %#v, want %#v", got, want)
			}
			if uri := server.OnlyRequest(t).URI; uri != tt.wantURI {
				t.Errorf("request URI = %q, want %q", uri, tt.wantURI)
			}
		})
	}
}

func TestFetchDetailsReadsNewestRelease(t *testing.T) {
	tests := []struct {
		name    string
		pkg     string
		fixture string
		want    domain.PackageDetails
	}{
		{
			name:    "abandoned for another package",
			pkg:     "swiftmailer/swiftmailer",
			fixture: "swiftmailer-swiftmailer.json",
			want: domain.PackageDetails{
				Description: "Swiftmailer, free feature-rich PHP mailer",
				Homepage:    "https://swiftmailer.symfony.com",
				Page:        testPageURL + "swiftmailer/swiftmailer",
				Published: map[string]time.Time{
					"6.3.0": time.Date(2021, time.October, 18, 15, 26, 12, 0, time.UTC),
					"6.2.7": time.Date(2021, time.March, 9, 12, 30, 35, 0, time.UTC),
					"6.2.6": time.Date(2021, time.March, 5, 12, 8, 49, 0, time.UTC),
					"6.2.5": time.Date(2021, time.January, 12, 9, 35, 59, 0, time.UTC),
				},
				Abandoned:   true,
				Replacement: "symfony/mailer",
			},
		},
		{
			name:    "abandoned without a replacement and with an empty homepage",
			pkg:     "fzaninotto/faker",
			fixture: "fzaninotto-faker.json",
			want: domain.PackageDetails{
				Description: "Faker is a PHP library that generates fake data for you.",
				Page:        testPageURL + "fzaninotto/faker",
				Published: map[string]time.Time{
					"1.9.2": time.Date(2020, time.December, 11, 9, 56, 16, 0, time.UTC),
					"1.9.1": time.Date(2019, time.December, 12, 13, 22, 17, 0, time.UTC),
					"1.9.0": time.Date(2019, time.November, 14, 13, 13, 6, 0, time.UTC),
				},
				Abandoned: true,
			},
		},
		{
			name:    "maintained",
			pkg:     "monolog/monolog",
			fixture: "monolog-monolog.json",
			want: domain.PackageDetails{
				Description: "Sends your logs to files, sockets, inboxes, databases and various web services",
				Homepage:    "https://github.com/Seldaek/monolog",
				Page:        testPageURL + "monolog/monolog",
				Published: map[string]time.Time{
					"3.12.1": time.Date(2026, time.September, 29, 19, 21, 12, 0, time.UTC),
					"3.12.0": time.Date(2026, time.September, 9, 8, 34, 20, 0, time.UTC),
					"3.11.0": time.Date(2026, time.September, 2, 12, 39, 56, 0, time.UTC),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := registryserver.Start(t, http.StatusOK, registryFixture(t, tt.fixture))

			got, err := newRegistry(server.URL).FetchDetails(t.Context(), composerPackage(tt.pkg))
			if err != nil {
				t.Fatalf("FetchDetails error = %v", err)
			}
			assertDetails(t, got, tt.want)
		})
	}
}

func TestFetchDetailsExpandsMinifiedReleases(t *testing.T) {
	server := registryserver.Start(t, http.StatusOK, registryFixture(t, "symfony-console.json"))

	got, err := newRegistry(server.URL).FetchDetails(t.Context(), composerPackage("symfony/console"))
	if err != nil {
		t.Fatalf("FetchDetails error = %v", err)
	}

	tests := []struct {
		version string
		want    time.Time
	}{
		{version: "8.2.0-BETA1", want: time.Date(2026, time.November, 4, 7, 7, 40, 0, time.UTC)},
		{version: "8.0.0", want: time.Date(2025, time.November, 21, 13, 19, 49, 0, time.UTC)},
		{version: "8.0.0-RC3", want: time.Date(2025, time.November, 21, 13, 19, 49, 0, time.UTC)},
		{version: "8.0.0-RC2", want: time.Date(2025, time.November, 14, 10, 4, 0, 0, time.UTC)},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			if at := got.Published[tt.version]; !at.Equal(tt.want) {
				t.Errorf("Published[%s] = %v, want %v", tt.version, at, tt.want)
			}
		})
	}
	if got.Description != "Eases the creation of beautiful and testable command line interfaces" || got.Homepage != "https://symfony.com" {
		t.Errorf("description %q, homepage %q, want those of the newest release", got.Description, got.Homepage)
	}
}

func TestFetchDetailsFollowsUnsetFields(t *testing.T) {
	tests := []struct {
		name     string
		minified string
		want     []string
	}{
		{name: "minified", minified: `"minified":"composer/2.0",`, want: []string{"2.0.0", "0.9.0", "0.8.0"}},
		{name: "not minified", want: []string{"2.0.0", "0.9.0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := `{` + tt.minified + `"packages":{"acme/lib":[
				{"version":"2.0.0","time":"2024-01-02T03:04:05+00:00","description":"Lib","abandoned":"acme/new"},
				{"version":"1.0.0","time":"__unset","abandoned":"__unset"},
				{"version":"0.9.0","time":"2023-01-02T03:04:05+00:00"},
				{"version":"0.8.0"}
			]}}`
			server := registryserver.Start(t, http.StatusOK, body)

			got, err := newRegistry(server.URL).FetchDetails(t.Context(), composerPackage("acme/lib"))
			if err != nil {
				t.Fatalf("FetchDetails error = %v", err)
			}

			published := []string{}
			for _, version := range []string{"2.0.0", "1.0.0", "0.9.0", "0.8.0"} {
				if _, ok := got.Published[version]; ok {
					published = append(published, version)
				}
			}
			if !reflect.DeepEqual(published, tt.want) {
				t.Errorf("versions with a release time = %v, want %v", published, tt.want)
			}
			if !got.Abandoned || got.Replacement != "acme/new" || got.Description != "Lib" {
				t.Errorf("details = %+v, want those of the newest release", got)
			}
		})
	}
}

func TestFetchDetailsReadsAbandonedMark(t *testing.T) {
	tests := []struct {
		mark            string
		wantAbandoned   bool
		wantReplacement string
	}{
		{mark: `true`, wantAbandoned: true},
		{mark: `"vendor/new"`, wantAbandoned: true, wantReplacement: "vendor/new"},
		{mark: `" vendor/new "`, wantAbandoned: true, wantReplacement: "vendor/new"},
		{mark: `false`},
		{mark: `""`},
		{mark: `null`},
		{mark: `{"use":"vendor/new"}`},
	}
	for _, tt := range tests {
		t.Run(tt.mark, func(t *testing.T) {
			body := `{"packages":{"acme/lib":[{"version":"1.0.0","abandoned":` + tt.mark + `}]}}`
			server := registryserver.Start(t, http.StatusOK, body)

			got, err := newRegistry(server.URL).FetchDetails(t.Context(), composerPackage("acme/lib"))
			if err != nil {
				t.Fatalf("FetchDetails error = %v", err)
			}
			if got.Abandoned != tt.wantAbandoned || got.Replacement != tt.wantReplacement {
				t.Errorf("abandoned = %v, replacement %q; want %v, %q", got.Abandoned, got.Replacement, tt.wantAbandoned, tt.wantReplacement)
			}
		})
	}
}

func TestFetchDetailsSkipsUnreadableTimes(t *testing.T) {
	body := `{"packages":{"acme/lib":[
		{"version":"3.0.0","time":"2024-01-02 03:04:05"},
		{"version":"2.0.0","time":null},
		{"version":"1.0.0","time":42},
		{"version":"0.1.0","time":"2020-01-02T03:04:05Z"}
	]}}`
	server := registryserver.Start(t, http.StatusOK, body)

	got, err := newRegistry(server.URL).FetchDetails(t.Context(), composerPackage("acme/lib"))
	if err != nil {
		t.Fatalf("FetchDetails error = %v", err)
	}
	want := map[string]time.Time{"0.1.0": time.Date(2020, time.January, 2, 3, 4, 5, 0, time.UTC)}
	if !reflect.DeepEqual(got.Published, want) {
		t.Errorf("Published = %v, want %v", got.Published, want)
	}
}

func TestMetadataAndDetailsShareOneDownload(t *testing.T) {
	server := registryserver.Start(t, http.StatusOK, registryFixture(t, "monolog-monolog.json"))
	registry := newRegistry(server.URL)

	if _, err := registry.FetchMetadata(t.Context(), composerPackage("monolog/monolog")); err != nil {
		t.Fatalf("FetchMetadata error = %v", err)
	}
	if _, err := registry.FetchDetails(t.Context(), composerPackage("monolog/monolog")); err != nil {
		t.Fatalf("FetchDetails error = %v", err)
	}
	if _, err := registry.FetchMetadata(t.Context(), composerPackage("monolog/monolog")); err != nil {
		t.Fatalf("second FetchMetadata error = %v", err)
	}

	if uri := server.OnlyRequest(t).URI; uri != "/p2/monolog/monolog.json" {
		t.Errorf("request URI = %q, want /p2/monolog/monolog.json", uri)
	}
}

func TestFetchMetadataTrimsBaseURL(t *testing.T) {
	server := registryserver.Start(t, http.StatusOK, registryFixture(t, "monolog-monolog.json"))

	if _, err := newRegistry(server.URL+"/").FetchMetadata(t.Context(), composerPackage("monolog/monolog")); err != nil {
		t.Fatalf("FetchMetadata error = %v", err)
	}

	if uri := server.OnlyRequest(t).URI; uri != "/p2/monolog/monolog.json" {
		t.Errorf("request URI = %q, want /p2/monolog/monolog.json", uri)
	}
}

func TestFetchDetailsWithoutPageURL(t *testing.T) {
	server := registryserver.Start(t, http.StatusOK, registryFixture(t, "monolog-monolog.json"))
	cfg := composer.DefaultRegistryConfig(testClient())
	cfg.BaseURL, cfg.PageURL = server.URL, ""

	got, err := composer.NewRegistry(cfg).FetchDetails(t.Context(), composerPackage("monolog/monolog"))

	if err != nil || got.Page != "" {
		t.Errorf("FetchDetails = page %q, error %v; want no page", got.Page, err)
	}
}

func TestFetchMetadataReportsFailures(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		wantClass error
	}{
		{name: "404", status: http.StatusNotFound, body: `404 not found, no packages here`, wantClass: domain.ErrNotFound},
		{name: "401", status: http.StatusUnauthorized, body: `{"error":"authentication required"}`, wantClass: domain.ErrUnauthorized},
		{name: "truncated JSON", status: http.StatusOK, body: `{"packages":{"acme/private":[`, wantClass: domain.ErrParse},
		{name: "JSON array", status: http.StatusOK, body: `[]`, wantClass: domain.ErrParse},
		{name: "another package", status: http.StatusOK, body: `{"packages":{"acme/other":[]}}`, wantClass: domain.ErrParse},
		{name: "release without a version", status: http.StatusOK, body: `{"packages":{"acme/private":[{"time":"2024-01-02T03:04:05Z"}]}}`, wantClass: domain.ErrParse},
		{name: "version that is not a string", status: http.StatusOK, body: `{"packages":{"acme/private":[{"version":1}]}}`, wantClass: domain.ErrParse},
		{name: "HTML instead of JSON", status: http.StatusOK, body: `<html>proxy login</html>`, wantClass: domain.ErrParse},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := registryserver.Start(t, tt.status, tt.body)

			_, err := newRegistry(server.URL).FetchMetadata(t.Context(), composerPackage("acme/private"))

			if !errors.Is(err, tt.wantClass) {
				t.Fatalf("FetchMetadata error = %v, want %v", err, tt.wantClass)
			}
			if !strings.Contains(err.Error(), "acme/private") {
				t.Errorf("error %q does not name the package", err)
			}
		})
	}
}

func TestDefaultRegistryConfig(t *testing.T) {
	cfg := composer.DefaultRegistryConfig(testClient())

	if cfg.BaseURL != "https://repo.packagist.org" || cfg.PageURL != "https://packagist.org/packages/" {
		t.Errorf("config = base %q, page %q; want Packagist", cfg.BaseURL, cfg.PageURL)
	}
	if cfg.PHPReleasesURL != "https://www.php.net/releases/index.php?json&max=-1&version=8" {
		t.Errorf("config = PHP releases %q, want every PHP 8 release on php.net", cfg.PHPReleasesURL)
	}
}

func assertDetails(t *testing.T, got, want domain.PackageDetails) {
	t.Helper()
	gotTimes, wantTimes := got.Published, want.Published
	got.Published, want.Published = nil, nil
	if !reflect.DeepEqual(got, want) {
		t.Errorf("details = %+v, want %+v", got, want)
	}
	if len(gotTimes) != len(wantTimes) {
		t.Errorf("Published = %v, want %v", gotTimes, wantTimes)
	}
	for version, at := range wantTimes {
		if !gotTimes[version].Equal(at) {
			t.Errorf("Published[%s] = %v, want %v", version, gotTimes[version], at)
		}
	}
}

func newRegistry(baseURL string) *composer.Registry {
	cfg := composer.DefaultRegistryConfig(testClient())
	cfg.BaseURL, cfg.PageURL, cfg.Packages = baseURL, testPageURL, cache.DefaultConfig()
	return composer.NewRegistry(cfg)
}

func newPHPRegistry(releasesURL string) *composer.Registry {
	cfg := composer.DefaultRegistryConfig(testClient())
	cfg.PageURL, cfg.PHPReleasesURL, cfg.Packages = testPageURL, releasesURL, cache.DefaultConfig()
	return composer.NewRegistry(cfg)
}

func testClient() *httpclient.Client {
	return httpclient.New(httpclient.DefaultConfig(testUserAgent, slog.New(slog.DiscardHandler)))
}

func composerPackage(name string) domain.Package {
	return domain.Package{Ecosystem: composer.Ecosystem, Name: name}
}

func registryFixture(t *testing.T, name string) string {
	t.Helper()
	return readFixture(t, filepath.Join(registryFixtures, name))
}
