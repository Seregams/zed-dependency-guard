package javascript

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
)

func DefaultRegistryConfig(client *httpclient.Client) RegistryConfig {
	return RegistryConfig{
		Client:   client,
		BaseURL:  DefaultRegistryURL,
		PageURL:  DefaultPageURL,
		Metadata: cache.DefaultConfig(),
		Details:  cache.DefaultConfig(),
	}
}

func NewRegistry(cfg RegistryConfig) *Registry {
	return &Registry{
		baseURL:  strings.TrimSuffix(cfg.BaseURL, "/"),
		pageURL:  cfg.PageURL,
		client:   cfg.Client,
		metadata: cache.New[domain.PackageMetadata](cfg.Metadata),
		details:  cache.New[domain.PackageDetails](cfg.Details),
	}
}

func (r *Registry) FetchMetadata(ctx context.Context, pkg domain.Package) (domain.PackageMetadata, error) {
	metadata, err := r.metadata.GetOrFetch(ctx, pkg.Name, func(ctx context.Context) (domain.PackageMetadata, error) {
		return r.download(ctx, pkg.Name)
	})
	if err != nil {
		return domain.PackageMetadata{}, fmt.Errorf("npm metadata of %s: %w", pkg.Name, err)
	}
	return metadata, nil
}

func (r *Registry) FetchDetails(ctx context.Context, pkg domain.Package) (domain.PackageDetails, error) {
	details, err := r.details.GetOrFetch(ctx, pkg.Name, func(ctx context.Context) (domain.PackageDetails, error) {
		return r.downloadDetails(ctx, pkg.Name)
	})
	if err != nil {
		return domain.PackageDetails{}, fmt.Errorf("npm details of %s: %w", pkg.Name, err)
	}
	return details, nil
}

func (r *Registry) downloadDetails(ctx context.Context, name string) (domain.PackageDetails, error) {
	body, err := r.client.Get(ctx, httpclient.Request{
		URL:    r.baseURL + "/" + escapedName(name),
		Header: http.Header{acceptHeader: []string{fullDocumentAccept}},
	})
	if err != nil {
		return domain.PackageDetails{}, fmt.Errorf("download: %w", err)
	}

	var document packageDocument
	if err := json.Unmarshal(body, &document); err != nil {
		return domain.PackageDetails{}, fmt.Errorf("decode: %w: %w", domain.ErrParse, err)
	}
	details := domain.PackageDetails{
		Description: strings.TrimSpace(document.Description),
		Homepage:    strings.TrimSpace(document.Homepage),
		Published:   publishTimes(document.Time),
	}
	if r.pageURL != "" {
		details.Page = r.pageURL + name
	}
	return details, nil
}

func publishTimes(raw map[string]json.RawMessage) map[string]time.Time {
	published := map[string]time.Time{}
	for version, value := range raw {
		var text string
		if registryTimeKeys[version] || json.Unmarshal(value, &text) != nil {
			continue
		}
		if at, err := time.Parse(time.RFC3339, text); err == nil {
			published[version] = at
		}
	}
	return published
}

func (r *Registry) download(ctx context.Context, name string) (domain.PackageMetadata, error) {
	body, err := r.client.Get(ctx, httpclient.Request{
		URL:    r.baseURL + "/" + escapedName(name),
		Header: http.Header{acceptHeader: []string{abbreviatedMetadataAccept}},
	})
	if err != nil {
		return domain.PackageMetadata{}, fmt.Errorf("download: %w", err)
	}

	var document registryDocument
	if err := json.Unmarshal(body, &document); err != nil {
		return domain.PackageMetadata{}, fmt.Errorf("decode: %w: %w", domain.ErrParse, err)
	}

	versions := slices.AppendSeq([]string{}, maps.Keys(document.Versions))
	slices.Sort(versions)
	deprecated := []string{}
	for _, version := range versions {
		if document.Versions[version].Deprecated != "" {
			deprecated = append(deprecated, version)
		}
	}
	tags := map[string]string{}
	maps.Copy(tags, document.DistTags)
	return domain.PackageMetadata{Versions: versions, Deprecated: deprecated, Tags: tags}, nil
}

func escapedName(name string) string {
	return strings.ReplaceAll(url.PathEscape(name), escapedSlash, npmEscapedSlash)
}
