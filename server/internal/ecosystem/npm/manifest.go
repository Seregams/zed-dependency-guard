package npm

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

// Parse reads the dependency sections of package.json; as in npm, the last of duplicate keys wins.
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
	return domain.Manifest{
		Path:             source.Path,
		PackageManager:   packageManagerField(root),
		Dependencies:     dependencies,
		PlatformVersions: map[string]string{},
	}, nil
}

func packageManagerField(root jsonpos.Value) string {
	value, ok := root.Lookup(packageManagerKey)
	if !ok || value.Kind != jsonpos.KindString {
		return ""
	}
	return value.Text
}

func sectionDependencies(text string, root jsonpos.Value, s section) []domain.Dependency {
	value, ok := root.Lookup(s.key)
	dependencies := []domain.Dependency{}
	if !ok || value.Kind != jsonpos.KindObject {
		return dependencies
	}

	for _, member := range value.Members {
		effective, _ := value.Lookup(member.Key)
		if effective.Range != member.Value.Range || member.Value.Kind != jsonpos.KindString {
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

// requirementRange locates the requirement at the end of the spec string; it is empty when the string has
// escapes.
func requirementRange(text string, value jsonpos.Value, requirement string) domain.ByteRange {
	start, end := value.Range.Start+len(quote), value.Range.End-len(quote)
	literal := text[start:end] == value.Text
	if requirement == "" || !literal || !strings.HasSuffix(value.Text, requirement) {
		return domain.ByteRange{}
	}
	return domain.ByteRange{Start: end - len(requirement), End: end}
}

func byteRange(r jsonpos.Range) domain.ByteRange {
	return domain.ByteRange{Start: r.Start, End: r.End}
}
