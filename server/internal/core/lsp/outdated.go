package lsp

import (
	"strings"

	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func outdated(checks []analysis.VersionCheck) []analysis.VersionCheck {
	found := []analysis.VersionCheck{}
	for _, check := range checks {
		if check.Err == nil && (check.Latest.StableOutsideRequirement || check.Latest.PrereleaseOutsideRequirement) {
			found = append(found, check)
		}
	}
	return found
}

func outdatedHint(position protocol.Position, check analysis.VersionCheck) protocol.InlayHint {
	latest, versions := check.Latest, []string{}
	if latest.StableOutsideRequirement {
		if hasNewerInSameMajor(latest) {
			versions = append(versions, latest.SameMajor)
		}
		versions = append(versions, latest.Stable)
	}
	if latest.PrereleaseOutsideRequirement {
		versions = append(versions, latest.Prerelease)
	}
	tooltip := protocol.InlayHintLabelPartTooltipFromString(outdatedMessage(check))
	return protocol.InlayHint{
		Position:    position,
		Label:       []protocol.InlayHintLabelPart{{Value: outdatedHintPrefix + strings.Join(versions, hintVersionSeparator), Tooltip: &tooltip}},
		PaddingLeft: true,
	}
}

func outdatedDiagnostic(specRange protocol.Range, check analysis.VersionCheck, severity protocol.DiagnosticSeverity) protocol.Diagnostic {
	return specDiagnostic(specRange, severity, outdatedCode, outdatedMessage(check))
}

func outdatedMessage(check analysis.VersionCheck) string {
	latest, requirement := check.Latest, check.Dependency.Spec.Requirement
	parts := []string{}
	if latest.StableOutsideRequirement {
		parts = append(parts, "Newer version "+latest.Stable+" is available")
		if hasNewerInSameMajor(latest) {
			parts = append(parts, "latest in the current major is "+latest.SameMajor)
		}
		if latest.PrereleaseOutsideRequirement {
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

func hasNewerInSameMajor(latest domain.LatestVersions) bool {
	return latest.SameMajor != "" && latest.SameMajor != latest.Stable
}
