package composer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/httpclient"
)

func DefaultRegistryConfig(client *httpclient.Client) RegistryConfig {
	return RegistryConfig{
		Client:         client,
		BaseURL:        DefaultRegistryURL,
		PageURL:        DefaultPageURL,
		PHPReleasesURL: DefaultPHPReleasesURL,
		Packages:       cache.DefaultConfig(),
	}
}

func NewRegistry(cfg RegistryConfig) *Registry {
	return &Registry{
		baseURL:        strings.TrimSuffix(cfg.BaseURL, "/"),
		pageURL:        cfg.PageURL,
		phpReleasesURL: cfg.PHPReleasesURL,
		client:         cfg.Client,
		packages:       cache.New[releases](cfg.Packages),
	}
}

// FetchMetadata lists the tagged releases from Packagist; the releases of PHP come from php.net.
func (r *Registry) FetchMetadata(ctx context.Context, pkg domain.Package) (domain.PackageMetadata, error) {
	found, err := r.releasesOf(ctx, pkg.Name)
	if err != nil {
		return domain.PackageMetadata{}, err
	}
	return found.metadata, nil
}

// FetchDetails comes from the cached document of FetchMetadata. PHP has no Packagist page.
func (r *Registry) FetchDetails(ctx context.Context, pkg domain.Package) (domain.PackageDetails, error) {
	found, err := r.releasesOf(ctx, pkg.Name)
	if err != nil {
		return domain.PackageDetails{}, err
	}
	details := found.details
	if r.pageURL != "" && pkg != PHP {
		details.Page = r.pageURL + pkg.Name
	}
	return details, nil
}

func (r *Registry) releasesOf(ctx context.Context, name string) (releases, error) {
	if name == PHP.Name {
		found, err := r.packages.GetOrFetch(ctx, name, r.downloadPHP)
		if err != nil {
			return releases{}, fmt.Errorf("php.net releases: %w", err)
		}
		return found, nil
	}
	found, err := r.packages.GetOrFetch(ctx, name, func(ctx context.Context) (releases, error) {
		return r.download(ctx, name)
	})
	if err != nil {
		return releases{}, fmt.Errorf("packagist releases of %s: %w", name, err)
	}
	return found, nil
}

func (r *Registry) download(ctx context.Context, name string) (releases, error) {
	body, err := r.client.Get(ctx, httpclient.Request{URL: fmt.Sprintf(releasesPathFormat, r.baseURL, escapedName(name))})
	if err != nil {
		return releases{}, fmt.Errorf("download: %w", err)
	}

	var document releasesDocument
	if err := json.Unmarshal(body, &document); err != nil {
		return releases{}, fmt.Errorf("decode: %w: %w", domain.ErrParse, err)
	}
	entries, ok := document.Packages[name]
	if !ok {
		return releases{}, fmt.Errorf("decode: %w: the document does not list %s", domain.ErrParse, name)
	}
	if document.Minified == minifiedFormat {
		entries = expand(entries)
	}
	return readReleases(entries)
}

// expand restores minified metadata as Composer's MetadataMinifier::expand does: an entry lists only what
// differs from the one before it, and "__unset" removes a field.
func expand(entries []releaseEntry) []releaseEntry {
	expanded := make([]releaseEntry, 0, len(entries))
	var previous releaseEntry
	for _, entry := range entries {
		previous = releaseEntry{
			Version:     inherit(previous.Version, entry.Version),
			Time:        inherit(previous.Time, entry.Time),
			Description: inherit(previous.Description, entry.Description),
			Homepage:    inherit(previous.Homepage, entry.Homepage),
			Abandoned:   inherit(previous.Abandoned, entry.Abandoned),
		}
		expanded = append(expanded, previous)
	}
	return expanded
}

func inherit(previous, current json.RawMessage) json.RawMessage {
	switch {
	case current == nil:
		return previous
	case string(current) == unsetMarker:
		return nil
	}
	return current
}

// readReleases takes versions and release times from the entries, newest first, and the description, homepage
// and abandoned mark from the newest.
func readReleases(entries []releaseEntry) (releases, error) {
	found := releases{
		metadata: domain.PackageMetadata{Versions: []string{}, Deprecated: []string{}, Tags: map[string]string{}},
		details:  domain.PackageDetails{Published: map[string]time.Time{}},
	}
	listed := map[string]bool{}
	for _, entry := range entries {
		var version, released string
		if err := json.Unmarshal(entry.Version, &version); err != nil || version == "" {
			return releases{}, fmt.Errorf("decode: %w: a release without a version", domain.ErrParse)
		}
		version = withoutPrefix(version)
		if !listed[version] {
			listed[version] = true
			found.metadata.Versions = append(found.metadata.Versions, version)
		}
		if json.Unmarshal(entry.Time, &released) != nil {
			continue
		}
		if at, err := time.Parse(time.RFC3339, released); err == nil {
			found.details.Published[version] = at
		}
	}
	slices.Sort(found.metadata.Versions)
	if len(entries) > 0 {
		newest := entries[0]
		found.details.Description = strings.TrimSpace(stringField(newest.Description))
		found.details.Homepage = strings.TrimSpace(stringField(newest.Homepage))
		found.details.Abandoned, found.details.Replacement = abandonedMark(newest.Abandoned)
	}
	return found, nil
}

// withoutPrefix drops the v of tags like v6.4.1, as Composer and OSV do.
func withoutPrefix(version string) string {
	if len(version) > 1 && strings.ContainsRune(versionPrefixes, rune(version[0])) && isDigit(version[1]) {
		return version[1:]
	}
	return version
}

func abandonedMark(raw json.RawMessage) (bool, string) {
	var replacement string
	if json.Unmarshal(raw, &replacement) == nil {
		return replacement != "", strings.TrimSpace(replacement)
	}
	var abandoned bool
	return json.Unmarshal(raw, &abandoned) == nil && abandoned, ""
}

func stringField(raw json.RawMessage) string {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return ""
	}
	return text
}

func escapedName(name string) string {
	vendor, project, _ := strings.Cut(name, "/")
	return url.PathEscape(vendor) + "/" + url.PathEscape(project)
}

func isDigit(c byte) bool {
	return '0' <= c && c <= '9'
}
