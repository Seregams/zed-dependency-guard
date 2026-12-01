package composer

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/jsonpos"
)

func (ManifestParser) Supports(path string) bool {
	if filepath.Base(path) != manifestFileName {
		return false
	}
	dirs := strings.Split(filepath.ToSlash(filepath.Dir(path)), "/")
	return !slices.Contains(dirs, installDirName)
}

// Parse reads require and require-dev of composer.json. Composer compares package names ignoring case, so the
// last spelling wins.
func (ManifestParser) Parse(_ context.Context, source domain.ManifestSource) (domain.Manifest, error) {
	root, err := jsonpos.Parse(source.Text)
	if err != nil {
		return domain.Manifest{}, fmt.Errorf("parse %s: %w: %w", source.Path, domain.ErrParse, err)
	}
	if root.Kind != jsonpos.KindObject {
		return domain.Manifest{}, fmt.Errorf("parse %s: %w: top-level value is a JSON %s, not an object",
			source.Path, domain.ErrParse, root.Kind)
	}

	dependencies := []domain.Dependency{}
	for _, s := range sections {
		dependencies = append(dependencies, sectionDependencies(source.Text, root, s)...)
	}
	return domain.Manifest{Path: source.Path, Dependencies: dependencies, PlatformVersions: platformVersions(root)}, nil
}

// platformVersions reads config.platform, the versions Composer assumes instead of the installed ones.
func platformVersions(root jsonpos.Value) map[string]string {
	versions := map[string]string{}
	config, ok := root.Lookup(configKey)
	if !ok || config.Kind != jsonpos.KindObject {
		return versions
	}
	platform, ok := config.Lookup(platformKey)
	if !ok || platform.Kind != jsonpos.KindObject {
		return versions
	}
	for _, member := range platform.Members {
		if member.Value.Kind == jsonpos.KindString {
			versions[strings.ToLower(member.Key)] = member.Value.Text
		}
	}
	return versions
}

func sectionDependencies(text string, root jsonpos.Value, s section) []domain.Dependency {
	value, ok := root.Lookup(s.key)
	dependencies := []domain.Dependency{}
	if !ok || value.Kind != jsonpos.KindObject {
		return dependencies
	}

	for i, member := range value.Members {
		if member.Value.Kind != jsonpos.KindString || declaredAgain(member.Key, value.Members[i+1:]) {
			continue
		}
		spec := classifySpec(member.Key, member.Value.Text)
		dependencies = append(dependencies, domain.Dependency{
			Name:             member.Key,
			Section:          s.key,
			Scope:            s.scope,
			Spec:             spec,
			NameRange:        byteRange(member.KeyRange),
			SpecRange:        byteRange(member.Value.Range),
			RequirementRange: requirementRange(text, member.Value, spec.Requirement),
		})
	}
	return dependencies
}

func declaredAgain(name string, later []jsonpos.Member) bool {
	return slices.ContainsFunc(later, func(m jsonpos.Member) bool { return strings.EqualFold(m.Key, name) })
}

// classifySpec tells platform requirements from packages. Of platform requirements only PHP names a package,
// the runtime whose vulnerabilities are checked.
func classifySpec(name, constraint string) domain.Spec {
	switch {
	case strings.EqualFold(name, PHP.Name):
		return domain.Spec{Kind: domain.SpecKindPlatform, Package: PHP, Requirement: constraint}
	case platformPackagePattern.MatchString(name):
		return domain.Spec{Kind: domain.SpecKindPlatform, Requirement: constraint}
	case !packageNamePattern.MatchString(name) || constraint == selfVersion:
		return domain.Spec{Kind: domain.SpecKindUnsupported}
	default:
		return domain.Spec{
			Kind:        domain.SpecKindConstraint,
			Package:     domain.Package{Ecosystem: Ecosystem, Name: strings.ToLower(name)},
			Requirement: constraint,
		}
	}
}

func requirementRange(text string, value jsonpos.Value, requirement string) domain.ByteRange {
	start, end := value.Range.Start+len(quote), value.Range.End-len(quote)
	if requirement == "" || text[start:end] != requirement {
		return domain.ByteRange{}
	}
	return domain.ByteRange{Start: start, End: end}
}

func byteRange(r jsonpos.Range) domain.ByteRange {
	return domain.ByteRange{Start: r.Start, End: r.End}
}
