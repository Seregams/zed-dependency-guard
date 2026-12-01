package lsp

import (
	"strings"

	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func outdated(lookups []analysis.Lookup) []analysis.Lookup {
	found := []analysis.Lookup{}
	for _, lookup := range lookups {
		if lookup.Err == nil && (lookup.Latest.StableIsNewer || lookup.Latest.PrereleaseIsNewer) {
			found = append(found, lookup)
		}
	}
	return found
}

// outdatedHint labels an outdated dependency: "↑ 18.3.1 · 19.0.0". The tooltip sits on the label part: Zed
// shows only the tooltip of the hovered part, never the hint's own.
func outdatedHint(position protocol.Position, lookup analysis.Lookup) protocol.InlayHint {
	latest, versions := lookup.Latest, []string{}
	if latest.StableIsNewer {
		if sameMajorDiffers(latest) {
			versions = append(versions, latest.SameMajor)
		}
		versions = append(versions, latest.Stable)
	}
	if latest.PrereleaseIsNewer {
		versions = append(versions, latest.Prerelease)
	}
	tooltip := protocol.InlayHintLabelPartTooltipFromString(outdatedMessage(lookup))
	return protocol.InlayHint{
		Position:    position,
		Label:       []protocol.InlayHintLabelPart{{Value: outdatedHintPrefix + strings.Join(versions, hintVersionSeparator), Tooltip: &tooltip}},
		PaddingLeft: true,
	}
}

func outdatedDiagnostic(specRange protocol.Range, lookup analysis.Lookup, severity protocol.DiagnosticSeverity) protocol.Diagnostic {
	return specDiagnostic(specRange, severity, outdatedCode, outdatedMessage(lookup))
}

func outdatedMessage(lookup analysis.Lookup) string {
	latest, requirement := lookup.Latest, lookup.Dependency.Spec.Requirement
	parts := []string{}
	if latest.StableIsNewer {
		parts = append(parts, "Newer version "+latest.Stable+" is available")
		if sameMajorDiffers(latest) {
			parts = append(parts, "latest in the current major is "+latest.SameMajor)
		}
		if latest.PrereleaseIsNewer {
			parts = append(parts, "latest pre-release is "+latest.Prerelease)
		}
	} else {
		parts = append(parts, "Newer pre-release "+latest.Prerelease+" is available")
	}
	if latest.Compatible == "" {
		parts = append(parts, "no published version matches "+requirement)
	} else {
		parts = append(parts, requirement+" allows up to "+latest.Compatible)
	}
	return strings.Join(parts, "; ")
}

func sameMajorDiffers(latest domain.LatestVersions) bool {
	return latest.SameMajor != "" && latest.SameMajor != latest.Stable
}
