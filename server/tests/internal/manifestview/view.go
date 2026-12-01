package manifestview

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// JSON renders the dependencies of a parsed manifest for a golden file, with each range shown both as
// offsets and as the text of the manifest it covers.
func JSON(t *testing.T, text string, parsed domain.Manifest) []byte {
	t.Helper()
	view := manifest{Path: parsed.Path, Dependencies: []dependency{}, PlatformVersions: parsed.PlatformVersions}
	for _, dep := range parsed.Dependencies {
		view.Dependencies = append(view.Dependencies, dependency{
			Name:             dep.Name,
			Section:          dep.Section,
			Scope:            string(dep.Scope),
			Kind:             string(dep.Spec.Kind),
			Ecosystem:        string(dep.Spec.Package.Ecosystem),
			Package:          dep.Spec.Package.Name,
			Requirement:      dep.Spec.Requirement,
			NameRange:        fmt.Sprintf("%d..%d", dep.NameRange.Start, dep.NameRange.End),
			NameText:         text[dep.NameRange.Start:dep.NameRange.End],
			SpecRange:        fmt.Sprintf("%d..%d", dep.SpecRange.Start, dep.SpecRange.End),
			SpecText:         text[dep.SpecRange.Start:dep.SpecRange.End],
			RequirementRange: fmt.Sprintf("%d..%d", dep.RequirementRange.Start, dep.RequirementRange.End),
			RequirementText:  text[dep.RequirementRange.Start:dep.RequirementRange.End],
		})
	}

	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(view); err != nil {
		t.Fatalf("encode golden view: %v", err)
	}
	return out.Bytes()
}
