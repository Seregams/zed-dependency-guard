package lsp

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/config"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func vulnerableDiagnostic(specRange protocol.Range, e analysis.Exposure, severity protocol.DiagnosticSeverity) protocol.Diagnostic {
	return specDiagnostic(specRange, severity, vulnerableCode, vulnerableMessage(e))
}

// vulnerableHint labels a vulnerable dependency with the highest severity and the nearest unaffected version:
// "⚠ HIGH → 4.17.21".
func vulnerableHint(position protocol.Position, e analysis.Exposure) protocol.InlayHint {
	label := vulnerableHintPrefix + unknownSeverityHint
	if highest := bySeverity(e.Vulnerabilities)[0].Severity; highest != domain.SeverityUnknown {
		label = vulnerableHintPrefix + strings.ToUpper(severityWords[highest])
	}
	if e.NearestUnaffected != "" {
		label += nearestHintSeparator + e.NearestUnaffected
	}
	tooltip := protocol.InlayHintLabelPartTooltipFromString(vulnerableMessage(e))
	return protocol.InlayHint{
		Position:    position,
		Label:       []protocol.InlayHintLabelPart{{Value: label, Tooltip: &tooltip}},
		PaddingLeft: true,
	}
}

func vulnerableMessage(e analysis.Exposure) string {
	vulns := bySeverity(e.Vulnerabilities)
	message := "Installed version " + installedText(e) + " is affected by "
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
	if e.NearestUnaffected == "" {
		return message + ". No unaffected version found"
	}
	return message + ". Nearest unaffected version: " + e.NearestUnaffected
}

func (f hoverFacts) vulnerabilityParagraphs(now time.Time) []string {
	if !f.exposed {
		return []string{}
	}
	paragraphs := []string{}
	if vulns := bySeverity(f.exposure.Vulnerabilities); len(vulns) > 0 {
		items := []string{}
		for _, vuln := range vulns[:min(len(vulns), maxHoverVulnerabilities)] {
			items = append(items, "- "+vulnerabilityItem(vuln))
		}
		if more := len(vulns) - maxHoverVulnerabilities; more > 0 {
			items = append(items, fmt.Sprintf("- and %d more", more))
		}
		nearest := "No unaffected version found"
		if version := f.exposure.NearestUnaffected; version != "" {
			nearest = "Nearest unaffected version: " + version + f.published(version, now)
		}
		paragraphs = append(paragraphs, "Vulnerabilities in "+installedText(f.exposure)+":", strings.Join(items, "\n"), nearest)
	}
	if len(f.exposure.Ignored) > 0 {
		items := []string{}
		for _, ignored := range slices.SortedStableFunc(slices.Values(f.exposure.Ignored), func(a, b analysis.IgnoredVulnerability) int {
			return moreSevereFirst(a.Vulnerability, b.Vulnerability)
		}) {
			items = append(items, "- "+f.ignoredItem(ignored))
		}
		paragraphs = append(paragraphs, "Ignored vulnerabilities in "+installedText(f.exposure)+":", strings.Join(items, "\n"))
	}
	return paragraphs
}

func (f hoverFacts) ignoredItem(ignored analysis.IgnoredVulnerability) string {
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

func installedText(e analysis.Exposure) string {
	if e.Origin == "" {
		return e.Installed
	}
	return e.Installed + " (" + e.Origin + ")"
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

// affectedText writes the ranges in npm syntax. Listed versions are shown only without ranges: for Packagist
// and PyPI OSV lists every version its ranges cover.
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
	for _, e := range events {
		switch e.Kind {
		case domain.RangeEventKindIntroduced:
			lower, open = "", true
			if e.Version != "" {
				lower = ">= " + e.Version + " "
			}
		case domain.RangeEventKindFixed:
			if open {
				intervals, open = append(intervals, inlineCode(lower+"< "+e.Version)), false
			}
		case domain.RangeEventKindLastAffected:
			if open {
				intervals, open = append(intervals, inlineCode(lower+"<= "+e.Version)), false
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
