package osv

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/httpclient"
)

func DefaultConfig(client *httpclient.Client, ecosystems map[domain.Ecosystem]string) Config {
	queries := cache.DefaultConfig()
	queries.TTL = queryTTL
	queries.MaxEntries = maxCachedQueries
	records := cache.DefaultConfig()
	records.TTL = recordTTL
	records.MaxEntries = maxCachedRecords
	return Config{Client: client, BaseURL: DefaultBaseURL, Ecosystems: ecosystems, Queries: queries, Records: records}
}

func New(cfg Config) *Source {
	return &Source{
		client:     cfg.Client,
		baseURL:    strings.TrimSuffix(cfg.BaseURL, "/"),
		ecosystems: cfg.Ecosystems,
		queries:    cache.New[[]vulnRef](cfg.Queries),
		records:    cache.New[record](cfg.Records),
	}
}

// FetchVulnerabilities lists the vulnerability IDs of each package version with batch queries and reads every
// record once; withdrawn records are left out. A package whose records could not all be read gets an error,
// since a partial list would hide what affects it. Records are cached by ID and modification time.
func (s *Source) FetchVulnerabilities(
	ctx context.Context, packages []domain.PackageVersion,
) (map[domain.PackageVersion]domain.VulnerabilityReport, error) {
	reports := map[domain.PackageVersion]domain.VulnerabilityReport{}
	queried := []domain.PackageVersion{}
	seen := map[domain.PackageVersion]bool{}
	for _, pkg := range packages {
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		if err := s.validate(pkg); err != nil {
			reports[pkg] = failedReport(pkg, err)
			continue
		}
		queried = append(queried, pkg)
	}

	refs, err := s.vulnerabilityRefs(ctx, queried)
	if err != nil {
		return nil, err
	}
	records, err := s.fetchRecords(ctx, uniqueRefs(refs))
	if err != nil {
		return nil, err
	}
	for i, pkg := range queried {
		reports[pkg] = s.report(pkg, refs[i], records)
	}
	return reports, nil
}

func (s *Source) validate(pkg domain.PackageVersion) error {
	if _, ok := s.ecosystems[pkg.Package.Ecosystem]; !ok {
		return fmt.Errorf("ecosystem %q: %w", pkg.Package.Ecosystem, errors.ErrUnsupported)
	}
	if pkg.Version == "" {
		return fmt.Errorf("no version: %w", errors.ErrUnsupported)
	}
	return nil
}

func (s *Source) vulnerabilityRefs(ctx context.Context, packages []domain.PackageVersion) ([][]vulnRef, error) {
	refs := make([][]vulnRef, len(packages))
	missing := []int{}
	for i, pkg := range packages {
		if cached, ok := s.queries.Get(queryKey(pkg)); ok {
			refs[i] = cached
		} else {
			missing = append(missing, i)
		}
	}

	asked := make([]domain.PackageVersion, len(missing))
	for j, i := range missing {
		asked[j] = packages[i]
	}
	fetched, err := s.queryRefs(ctx, asked)
	if err != nil {
		return nil, err
	}
	for j, i := range missing {
		refs[i] = fetched[j]
		s.queries.Put(queryKey(packages[i]), fetched[j])
	}
	return refs, nil
}

func (s *Source) packageRef(pkg domain.Package) packageRef {
	return packageRef{Name: pkg.Name, Ecosystem: s.ecosystems[pkg.Ecosystem]}
}

func (s *Source) report(pkg domain.PackageVersion, refs []vulnRef, records map[vulnRef]recordResult) domain.VulnerabilityReport {
	ref := s.packageRef(pkg.Package)
	vulns := []domain.Vulnerability{}
	for _, vuln := range refs {
		result := records[vuln]
		if result.err != nil {
			return failedReport(pkg, result.err)
		}
		if result.record.Withdrawn == "" {
			vulns = append(vulns, translate(result.record, ref))
		}
	}
	return domain.VulnerabilityReport{Vulnerabilities: mergeAliases(vulns)}
}

func failedReport(pkg domain.PackageVersion, err error) domain.VulnerabilityReport {
	return domain.VulnerabilityReport{
		Vulnerabilities: []domain.Vulnerability{},
		Err:             fmt.Errorf("vulnerabilities of %s@%s: %w", pkg.Package.Name, pkg.Version, err),
	}
}

func uniqueRefs(refs [][]vulnRef) []vulnRef {
	unique := slices.Concat(refs...)
	slices.SortFunc(unique, compareRefs)
	return slices.Compact(unique)
}

func compareRefs(a, b vulnRef) int {
	return cmp.Or(strings.Compare(a.ID, b.ID), strings.Compare(a.Modified, b.Modified))
}

func queryKey(pkg domain.PackageVersion) string {
	return strings.Join([]string{string(pkg.Package.Ecosystem), pkg.Package.Name, pkg.Version}, keySeparator)
}

func recordKey(ref vulnRef) string {
	return ref.ID + keySeparator + ref.Modified
}
