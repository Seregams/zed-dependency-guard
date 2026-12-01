package php_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/languages/php"
)

func TestVulnerabilitySourceAsksPHPApart(t *testing.T) {
	runtime := domain.PackageVersion{Package: php.Runtime, Version: "8.5.11"}
	pkg := composerVersion("laravel/framework", "12.70.0")
	runtimeSource := &fakeVulnerabilities{reports: reportsWith(runtime, "GHSA-php")}
	packages := &fakeVulnerabilities{reports: reportsWith(pkg, "GHSA-laravel")}

	reports, err := php.NewVulnerabilitySource(packages, runtimeSource).FetchVulnerabilities(t.Context(), []domain.PackageVersion{pkg, runtime})

	if err != nil {
		t.Fatalf("FetchVulnerabilities error = %v", err)
	}
	if got := runtimeSource.askedFor(); !reflect.DeepEqual(got, [][]domain.PackageVersion{{runtime}}) {
		t.Errorf("PHP source asked about %v, want only PHP", got)
	}
	if got := packages.askedFor(); !reflect.DeepEqual(got, [][]domain.PackageVersion{{pkg}}) {
		t.Errorf("package source asked about %v, want only the package", got)
	}
	if reports[runtime].Vulnerabilities[0].ID != "GHSA-php" || reports[pkg].Vulnerabilities[0].ID != "GHSA-laravel" {
		t.Errorf("reports = %+v, want each from its source", reports)
	}
}

func TestVulnerabilitySourceFailures(t *testing.T) {
	runtime := domain.PackageVersion{Package: php.Runtime, Version: "8.5.11"}
	pkg := composerVersion("laravel/framework", "12.70.0")
	failure := errors.New("source down")
	tests := []struct {
		name         string
		packages     []domain.PackageVersion
		phpErr       error
		packagesErr  error
		wantCallErr  bool
		wantFailedOf []domain.PackageVersion
	}{
		{name: "PHP source fails", packages: []domain.PackageVersion{pkg, runtime}, phpErr: failure, wantFailedOf: []domain.PackageVersion{runtime}},
		{name: "package source fails", packages: []domain.PackageVersion{pkg, runtime}, packagesErr: failure, wantFailedOf: []domain.PackageVersion{pkg}},
		{name: "both fail", packages: []domain.PackageVersion{pkg, runtime}, phpErr: failure, packagesErr: failure, wantCallErr: true},
		{name: "the only source asked fails", packages: []domain.PackageVersion{runtime}, phpErr: failure, packagesErr: nil, wantCallErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runtimeSource := &fakeVulnerabilities{reports: reportsWith(runtime, "GHSA-php"), err: tt.phpErr}
			packages := &fakeVulnerabilities{reports: reportsWith(pkg, "GHSA-laravel"), err: tt.packagesErr}

			reports, err := php.NewVulnerabilitySource(packages, runtimeSource).FetchVulnerabilities(t.Context(), tt.packages)

			if tt.wantCallErr {
				if !errors.Is(err, failure) {
					t.Errorf("FetchVulnerabilities error = %v, want %v", err, failure)
				}
				return
			}
			if err != nil {
				t.Fatalf("FetchVulnerabilities error = %v", err)
			}
			for _, pv := range tt.wantFailedOf {
				if !errors.Is(reports[pv].Err, failure) || len(reports[pv].Vulnerabilities) != 0 {
					t.Errorf("report of %v = %+v, want the failure and no vulnerabilities", pv, reports[pv])
				}
			}
		})
	}
}

func TestVulnerabilitySourceWithoutPHP(t *testing.T) {
	pkg := composerVersion("laravel/framework", "12.70.0")
	runtimeSource := &fakeVulnerabilities{}

	_, err := php.NewVulnerabilitySource(&fakeVulnerabilities{reports: reportsWith(pkg)}, runtimeSource).
		FetchVulnerabilities(t.Context(), []domain.PackageVersion{pkg})

	if err != nil || len(runtimeSource.askedFor()) != 0 {
		t.Errorf("FetchVulnerabilities = error %v, PHP source asked %v; want no PHP query", err, runtimeSource.askedFor())
	}
}
