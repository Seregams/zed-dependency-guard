package ghsa

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/httpclient"
)

func DefaultConfig(
	client *httpclient.Client, repositories map[domain.Package]string, versions map[domain.Ecosystem]domain.VersionScheme,
) Config {
	advisories := cache.DefaultConfig()
	advisories.TTL = advisoriesTTL
	advisories.MaxEntries = maxCachedAdvisory
	return Config{Client: client, BaseURL: DefaultBaseURL, Repositories: repositories, Versions: versions, Advisories: advisories}
}

func New(cfg Config) *Source {
	return &Source{
		client:       cfg.Client,
		baseURL:      strings.TrimSuffix(cfg.BaseURL, "/"),
		repositories: cfg.Repositories,
		versions:     cfg.Versions,
		advisories:   cache.New[[]advisory](cfg.Advisories),
	}
}

// FetchVulnerabilities reads the published advisories of the GitHub repository each package comes from and
// lists those whose ranges cover its version. Every advisory of a repository is taken to concern its package.
func (s *Source) FetchVulnerabilities(
	ctx context.Context, packages []domain.PackageVersion,
) (map[domain.PackageVersion]domain.VulnerabilityReport, error) {
	reports := map[domain.PackageVersion]domain.VulnerabilityReport{}
	var fetchErr error
	checked := 0
	for _, pv := range packages {
		if _, seen := reports[pv]; seen {
			continue
		}
		repository, hasRepository := s.repositories[pv.Package]
		scheme, hasScheme := s.versions[pv.Package.Ecosystem]
		if !hasRepository || !hasScheme || pv.Version == "" {
			reports[pv] = failedReport(pv, fmt.Errorf("no repository, version scheme or version: %w", errors.ErrUnsupported))
			continue
		}
		advisories, err := s.advisoriesOf(ctx, repository)
		if err != nil {
			fetchErr = cmp.Or(fetchErr, err)
			reports[pv] = failedReport(pv, err)
			continue
		}
		checked++
		vulns, err := affecting(advisories, scheme, pv.Version)
		if err != nil {
			reports[pv] = failedReport(pv, err)
			continue
		}
		reports[pv] = domain.VulnerabilityReport{Vulnerabilities: vulns}
	}
	if checked == 0 && fetchErr != nil {
		return nil, fmt.Errorf("no package checked: %w", fetchErr)
	}
	return reports, nil
}

func (s *Source) advisoriesOf(ctx context.Context, repository string) ([]advisory, error) {
	advisories, err := s.advisories.GetOrFetch(ctx, repository, func(ctx context.Context) ([]advisory, error) {
		return s.download(ctx, repository)
	})
	if err != nil {
		return nil, fmt.Errorf("advisories of %s: %w", repository, err)
	}
	return advisories, nil
}

func (s *Source) download(ctx context.Context, repository string) ([]advisory, error) {
	owner, name, ok := strings.Cut(repository, repositorySeparator)
	if !ok || owner == "" || name == "" || strings.Contains(name, repositorySeparator) {
		return nil, fmt.Errorf("repository %q is not owner/name: %w", repository, errors.ErrUnsupported)
	}
	header := http.Header{}
	header.Set(acceptHeader, acceptValue)
	header.Set(apiVersionHeader, apiVersionValue)

	advisories := []advisory{}
	next := fmt.Sprintf(advisoriesPathFormat, s.baseURL, url.PathEscape(owner), url.PathEscape(name))
	for range maxPages {
		page, err := s.client.GetPage(ctx, httpclient.Request{URL: next, Header: header})
		if err != nil {
			return nil, fmt.Errorf("download: %w", err)
		}
		var documents []advisoryDocument
		if err := json.Unmarshal(page.Body, &documents); err != nil {
			return nil, fmt.Errorf("decode: %w: %w", domain.ErrParse, err)
		}
		for _, document := range documents {
			if document.WithdrawnAt == "" {
				advisories = append(advisories, translate(document))
			}
		}
		if page.Next == "" {
			return advisories, nil
		}
		next = page.Next
	}
	return nil, fmt.Errorf("download: %w: more than %d pages of advisories", domain.ErrParse, maxPages)
}

func failedReport(pv domain.PackageVersion, err error) domain.VulnerabilityReport {
	return domain.VulnerabilityReport{
		Vulnerabilities: []domain.Vulnerability{},
		Err:             fmt.Errorf("advisories of %s@%s: %w", pv.Package.Name, pv.Version, err),
	}
}
