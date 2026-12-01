package composer_test

import (
	"context"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/composer"
)

func (p *fakePHP) Version(context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	return p.version, p.err
}

func (p *fakePHP) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (f *fakeVulnerabilities) FetchVulnerabilities(
	_ context.Context, packages []domain.PackageVersion,
) (map[domain.PackageVersion]domain.VulnerabilityReport, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, packages)
	if f.err != nil {
		return nil, f.err
	}
	return f.reports, nil
}

func (f *fakeVulnerabilities) askedFor() [][]domain.PackageVersion {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]domain.PackageVersion{}, f.asked...)
}

func reportsWith(pv domain.PackageVersion, ids ...string) map[domain.PackageVersion]domain.VulnerabilityReport {
	vulns := []domain.Vulnerability{}
	for _, id := range ids {
		vulns = append(vulns, domain.Vulnerability{ID: id})
	}
	return map[domain.PackageVersion]domain.VulnerabilityReport{pv: {Vulnerabilities: vulns}}
}

func manifestRequiring(platform map[string]string, deps ...domain.Dependency) domain.Manifest {
	return domain.Manifest{Path: manifestPath, Dependencies: deps, PlatformVersions: platform}
}

func platformDependency(name string, pkg domain.Package) domain.Dependency {
	return domain.Dependency{Name: name, Section: "require", Spec: domain.Spec{Kind: domain.SpecKindPlatform, Package: pkg, Requirement: "^8.2"}}
}

func runtimeVersion(version, origin string) domain.RuntimeVersion {
	return domain.RuntimeVersion{PackageVersion: domain.PackageVersion{Package: composer.PHP, Version: version}, Origin: origin}
}

func phpScript(body string) string {
	return "#!/bin/sh\n[ \"$1\" = \"-n\" ] && [ \"$2\" = \"-r\" ] || exit 2\n" + body + "\n"
}
