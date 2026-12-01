package composer

import (
	"context"
	"errors"
	"fmt"
	"maps"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// NewVulnerabilitySource asks php about PHP itself and packages about the rest: package databases do not
// cover the runtime.
func NewVulnerabilitySource(packages, php domain.VulnerabilitySource) *VulnerabilitySource {
	return &VulnerabilitySource{packages: packages, php: php}
}

func (s *VulnerabilitySource) FetchVulnerabilities(
	ctx context.Context, packages []domain.PackageVersion,
) (map[domain.PackageVersion]domain.VulnerabilityReport, error) {
	runtime, others := []domain.PackageVersion{}, []domain.PackageVersion{}
	for _, pv := range packages {
		if pv.Package == PHP {
			runtime = append(runtime, pv)
		} else {
			others = append(others, pv)
		}
	}

	phpReports, phpErr := ask(ctx, s.php, runtime)
	packageReports, packagesErr := ask(ctx, s.packages, others)
	failed := errors.Join(phpErr, packagesErr)
	if failed != nil && (len(runtime) == 0 || phpErr != nil) && (len(others) == 0 || packagesErr != nil) {
		return nil, fmt.Errorf("vulnerabilities: %w", failed)
	}
	reports := maps.Clone(phpReports)
	maps.Copy(reports, packageReports)
	return reports, nil
}

func ask(
	ctx context.Context, source domain.VulnerabilitySource, packages []domain.PackageVersion,
) (map[domain.PackageVersion]domain.VulnerabilityReport, error) {
	if len(packages) == 0 {
		return map[domain.PackageVersion]domain.VulnerabilityReport{}, nil
	}
	reports, err := source.FetchVulnerabilities(ctx, packages)
	if err == nil {
		return reports, nil
	}
	failed := map[domain.PackageVersion]domain.VulnerabilityReport{}
	for _, pv := range packages {
		failed[pv] = domain.VulnerabilityReport{Vulnerabilities: []domain.Vulnerability{}, Err: err}
	}
	return failed, fmt.Errorf("ask about %d packages: %w", len(packages), err)
}
