package lsp

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/config"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func vulnerableDiagnostic(specRange protocol.Range, vulnerable analysis.VulnerableDependency, severity protocol.DiagnosticSeverity) protocol.Diagnostic {
	return specDiagnostic(specRange, severity, vulnerableCode, vulnerableMessage(vulnerable))
}

func vulnerableHint(position protocol.Position, vulnerable analysis.VulnerableDependency) protocol.InlayHint {
	label := vulnerableHintPrefix + unknownSeverityHint
	if highest := bySeverity(vulnerable.Vulnerabilities)[0].Severity; highest != domain.SeverityUnknown {
		label = vulnerableHintPrefix + strings.ToUpper(severityWords[highest])
	}
	if vulnerable.NearestSafeVersion != "" {
		label += nearestHintSeparator + vulnerable.NearestSafeVersion
	}
	tooltip := protocol.InlayHintLabelPartTooltipFromString(vulnerableMessage(vulnerable))
	return protocol.InlayHint{
		Position:    position,
		Label:       []protocol.InlayHintLabelPart{{Value: label, Tooltip: &tooltip}},
		PaddingLeft: true,
	}
}

func vulnerableMessage(vulnerable analysis.VulnerableDependency) string {
	vulns := bySeverity(vulnerable.Vulnerabilities)
	message := "Installed version " + installedText(vulnerable) + " is affected by "
	if len(vulns) == 1 {
		message += vulns[0].ID + " (" + severityWords[vulns[0].Severity] + ")"
		if summary := strings.TrimRight(vulns[0].Summary, "."); summary != "" {
			message += ": " + summary
		}
	} else {
		message += fmt.Sprintf("%d known vulnerabilities", len(vulns))
		if highest := vulns[0].Severity; highest != domain.SeverityUnknown {
			message += ", the most severe " + severityWords[highest]
		}
		ids := []string{}
		for _, vuln := range vulns[:min(len(vulns), maxMessageIDs)] {
			ids = append(ids, vuln.ID)
		}
		message += ": " + strings.Join(ids, ", ")
		if more := len(vulns) - maxMessageIDs; more > 0 {
			message += fmt.Sprintf(" and %d more", more)
		}
	}
	if vulnerable.NearestSafeVersion == "" {
		return message + ". No unaffected version found"
	}
	return message + ". Nearest unaffected version: " + vulnerable.NearestSafeVersion
}

func (f hoverData) vulnerabilityParagraphs(now time.Time) []string {
	if !f.vulnerableFound {
		return []string{}
	}
	paragraphs := []string{}
	if vulns := bySeverity(f.vulnerable.Vulnerabilities); len(vulns) > 0 {
		items := []string{}
		for _, vuln := range vulns[:min(len(vulns), maxHoverVulnerabilities)] {
			items = append(items, "- "+vulnerabilityItem(vuln))
		}
		if more := len(vulns) - maxHoverVulnerabilities; more > 0 {
			items = append(items, fmt.Sprintf("- and %d more", more))
		}
		nearest := "No unaffected version found"
		if version := f.vulnerable.NearestSafeVersion; version != "" {
			nearest = "Nearest unaffected version: " + version + f.published(version, now)
		}
		paragraphs = append(paragraphs, "Vulnerabilities in "+installedText(f.vulnerable)+":", strings.Join(items, "\n"), nearest)
	}
	if len(f.vulnerable.Ignored) > 0 {
		items := []string{}
		for _, ignored := range slices.SortedStableFunc(slices.Values(f.vulnerable.Ignored), func(a, b analysis.IgnoredVulnerability) int {
			return moreSevereFirst(a.Vulnerability, b.Vulnerability)
		}) {
			items = append(items, "- "+f.ignoredItem(ignored))
		}
		paragraphs = append(paragraphs, "Ignored vulnerabilities in "+installedText(f.vulnerable)+":", strings.Join(items, "\n"))
	}
	return paragraphs
}

func (f hoverData) ignoredItem(ignored analysis.IgnoredVulnerability) string {
	vuln := ignored.Vulnerability
	item := vulnerabilityLink(vuln) + " · " + severityWords[vuln.Severity]
	i := slices.IndexFunc(f.vulnerabilityIgnores, func(ignore config.VulnerabilityIgnore) bool { return ignore.ID == ignored.IgnoredAs })
	if i < 0 {
		return item
	}
	ignore := f.vulnerabilityIgnores[i].Ignore
	if !ignore.Until.IsZero() {
		item += " · until " + ignore.Until.String()
	}
	return item + reasonNote(ignore.Reason)
}

func ignoreNote(ignore config.Ignore) string {
	note := ""
	if !ignore.Until.IsZero() {
		note += " until " + ignore.Until.String()
	}
	return note + reasonNote(ignore.Reason)
}

func reasonNote(reason string) string {
	if reason = strings.TrimSpace(reason); reason == "" {
		return ""
	}
	return ": " + markdownEscaper.Replace(reason)
}

func installedText(vulnerable analysis.VulnerableDependency) string {
	if vulnerable.Origin == "" {
		return vulnerable.Installed
	}
	return vulnerable.Installed + " (" + vulnerable.Origin + ")"
}

func vulnerabilityLink(vuln domain.Vulnerability) string {
	id := markdownEscaper.Replace(vuln.ID)
	if vuln.Page == "" {
		return id
	}
	return markdownLink(id, vuln.Page)
}

func vulnerabilityItem(vuln domain.Vulnerability) string {
	parts := []string{vulnerabilityLink(vuln)}
	if len(vuln.Aliases) > 0 {
		parts = append(parts, markdownEscaper.Replace(strings.Join(vuln.Aliases, ", ")))
	}
	parts = append(parts, severityWords[vuln.Severity])
	item := strings.Join(parts, " · ")
	if vuln.Summary != "" {
		item += ": " + markdownEscaper.Replace(strings.TrimRight(vuln.Summary, "."))
	}
	if affected := affectedText(vuln); affected != "" {
		item += "; affected " + affected
	}
	return item
}

func affectedText(vuln domain.Vulnerability) string {
	parts := []string{}
	for _, r := range vuln.AffectedRanges {
		parts = append(parts, rangeIntervals(r.Events)...)
	}
	if len(parts) > 0 {
		return strings.Join(parts, ", ")
	}
	for _, version := range vuln.AffectedVersions[:min(len(vuln.AffectedVersions), maxListedVersions)] {
		parts = append(parts, inlineCode(version))
	}
	text := strings.Join(parts, ", ")
	if more := len(vuln.AffectedVersions) - maxListedVersions; more > 0 {
		text += fmt.Sprintf(" and %d more versions", more)
	}
	return text
}

func rangeIntervals(events []domain.RangeEvent) []string {
	intervals := []string{}
	lower, open := "", false
	for _, event := range events {
		switch event.Kind {
		case domain.RangeEventKindIntroduced:
			lower, open = "", true
			if event.Version != "" {
				lower = ">= " + event.Version + " "
			}
		case domain.RangeEventKindFixed:
			if open {
				intervals, open = append(intervals, inlineCode(lower+"< "+event.Version)), false
			}
		case domain.RangeEventKindLastAffected:
			if open {
				intervals, open = append(intervals, inlineCode(lower+"<= "+event.Version)), false
			}
		case domain.RangeEventKindLimit:
		}
	}
	switch {
	case open && lower != "":
		intervals = append(intervals, inlineCode(strings.TrimSpace(lower)))
	case open:
		intervals = append(intervals, "all versions")
	}
	return intervals
}

func bySeverity(vulns []domain.Vulnerability) []domain.Vulnerability {
	return slices.SortedStableFunc(slices.Values(vulns), moreSevereFirst)
}

func moreSevereFirst(a, b domain.Vulnerability) int {
	return cmp.Or(
		slices.Index(domain.SeverityOrder, b.Severity)-slices.Index(domain.SeverityOrder, a.Severity),
		strings.Compare(a.ID, b.ID),
	)
}
