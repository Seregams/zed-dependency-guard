package lsp

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/exp/jsonrpc2"
	protocol "typefox.dev/lsp"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/textpos"
)

// hover describes the dependency under the cursor. A registry package is answered asynchronously, so waiting
// for its details does not hold up the messages behind it.
func (s *Server) hover(ctx context.Context, req *jsonrpc2.Request) (any, error) {
	var params protocol.HoverParams
	if err := protocol.UnmarshalJSON(req.Params, &params); err != nil {
		return nil, fmt.Errorf("%w: hover: %w", jsonrpc2.ErrInvalidParams, err)
	}
	uri := params.TextDocument.URI
	doc, ok := s.documents.Get(string(uri))
	if !ok {
		return nullResult, nil
	}

	mapper := textpos.NewMapper(doc.Text, s.positionEncoding())
	offset, err := mapper.Offset(textPosition(params.Position))
	if err != nil {
		s.logger.Debug("hover outside the document", "uri", uri, "error", err)
		return nullResult, nil
	}
	dep, ok := s.analyzer.DependencyAt(string(uri), doc.Version, offset)
	if !ok {
		return nullResult, nil
	}
	hoverRange, err := lspRange(mapper, dep.NameRange.Start, dep.SpecRange.End)
	if err != nil {
		return nil, fmt.Errorf("hover %s: %w", uri, err)
	}

	settings := s.currentSettings()
	facts := hoverFacts{dep: dep, vulnerabilityIgnores: settings.Vulnerabilities.Ignore}
	facts.lookup, facts.lookedUp = s.lookupOf(string(uri), doc.Version, dep)
	facts.installed, facts.resolved = s.analyzer.Installed(string(uri), dep)
	facts.exposure, facts.exposed = s.findingsOf(string(uri), doc.Version, dep)
	facts.checkErr = s.analyzer.VulnerabilityCheckError(string(uri), doc.Version, dep)
	facts.updatesIgnore, facts.updatesIgnored = updatesIgnore(settings, dep, s.clock.Now())
	if dep.Spec.Package.Name == "" {
		return facts.hover(hoverRange, s.clock.Now()), nil
	}
	go s.answerHoverWithDetails(ctx, req.ID, string(uri), facts, hoverRange)
	return nil, jsonrpc2.ErrAsyncResponse
}

// answerHoverWithDetails waits up to hoverDetailsWait for the package details and answers without them when
// they are late.
func (s *Server) answerHoverWithDetails(ctx context.Context, id jsonrpc2.ID, key string, facts hoverFacts, hoverRange protocol.Range) {
	detailsCtx, cancel := context.WithTimeout(ctx, hoverDetailsWait)
	details, err := s.analyzer.Details(detailsCtx, key, facts.dep)
	cancel()
	if err != nil {
		s.logger.Debug("hover without package details", "uri", key, "dependency", facts.dep.Name, "error", err)
	}
	facts.details = details

	var result any = facts.hover(hoverRange, s.clock.Now())
	var answerErr error
	if ctx.Err() != nil {
		result, answerErr = nil, protocol.RequestCancelledError
	}
	if err := s.connection().Respond(id, result, answerErr); err != nil {
		s.logger.Warn("answer hover", "uri", key, "error", err)
	}
}

func (s *Server) lookupOf(key string, version int32, dep domain.Dependency) (analysis.Lookup, bool) {
	for _, lookup := range s.lookups(key, version) {
		if lookup.Dependency.NameRange == dep.NameRange {
			return lookup, true
		}
	}
	return analysis.Lookup{}, false
}

func (s *Server) findingsOf(key string, version int32, dep domain.Dependency) (analysis.Exposure, bool) {
	findings, _ := s.analyzer.Findings(key, version)
	for _, e := range findings {
		if e.Dependency.NameRange == dep.NameRange {
			return e, true
		}
	}
	return analysis.Exposure{}, false
}

func (f hoverFacts) hover(hoverRange protocol.Range, now time.Time) protocol.Hover {
	return protocol.Hover{
		Contents: protocol.MarkupContent{Kind: protocol.Markdown, Value: f.markdown(now)},
		Range:    hoverRange,
	}
}

func (f hoverFacts) markdown(now time.Time) string {
	dep, latest := f.dep, f.lookup.Latest
	paragraphs := []string{inlineCode(dep.Name) + " · " + inlineCode(dep.Section)}
	if dep.Spec.Package.Name != "" && dep.Spec.Package.Name != dep.Name {
		paragraphs = append(paragraphs, "Alias of "+inlineCode(dep.Spec.Package.Name))
	}
	if line := f.abandonedLine(); line != "" {
		paragraphs = append(paragraphs, line)
	}
	if f.details.Description != "" {
		paragraphs = append(paragraphs, markdownEscaper.Replace(f.details.Description))
	}
	paragraphs = append(paragraphs, f.specLine())
	for _, line := range []string{f.lookupFailureLine(), f.installedLine(now), f.uncheckedLine()} {
		if line != "" {
			paragraphs = append(paragraphs, line)
		}
	}
	paragraphs = append(paragraphs, f.vulnerabilityParagraphs(now)...)

	if f.lookedUp && f.lookup.Err == nil {
		if sameMajorDiffers(latest) {
			paragraphs = append(paragraphs, "Latest in your major version: "+latest.SameMajor+f.published(latest.SameMajor, now))
		}
		if latest.Stable != "" {
			paragraphs = append(paragraphs, "Latest version: "+latest.Stable+f.published(latest.Stable, now))
		}
		if latest.Prerelease != "" {
			paragraphs = append(paragraphs, "Latest pre-release: "+latest.Prerelease+f.published(latest.Prerelease, now))
		}
	}
	if f.updatesIgnored {
		paragraphs = append(paragraphs, "Updates ignored"+ignoreNote(f.updatesIgnore.Ignore))
	}
	if links := f.links(); links != "" {
		paragraphs = append(paragraphs, links)
	}
	return strings.Join(paragraphs, "\n\n")
}

func (f hoverFacts) abandonedLine() string {
	switch {
	case !f.details.Abandoned:
		return ""
	case f.details.Replacement != "":
		return "Abandoned: no longer maintained, use " + inlineCode(f.details.Replacement) + " instead"
	}
	return "Abandoned: no longer maintained"
}

func (f hoverFacts) specLine() string {
	line := specKindLabels[f.dep.Spec.Kind]
	if f.dep.Spec.Requirement != "" {
		line += " " + inlineCode(f.dep.Spec.Requirement)
	}
	if !f.lookedUp || f.lookup.Err != nil {
		return line
	}
	if f.lookup.Latest.Compatible == "" {
		return line + " matches no published version"
	}
	return line + " allows up to " + f.lookup.Latest.Compatible
}

func (f hoverFacts) lookupFailureLine() string {
	if !f.lookedUp || f.lookup.Err == nil {
		return ""
	}
	registry := string(f.dep.Spec.Package.Ecosystem)
	switch err := f.lookup.Err; {
	case errors.Is(err, domain.ErrNotFound):
		return "Not found on " + registry + ": a private package, or one not published there"
	case errors.Is(err, domain.ErrUnauthorized):
		return registry + " asks for authorization: private packages are not supported yet"
	case errors.Is(err, domain.ErrRateLimited):
		return registry + " limits requests: versions unknown for now"
	case errors.Is(err, domain.ErrNetwork), errors.Is(err, domain.ErrTimeout):
		return registry + " could not be reached: versions unknown"
	}
	return "Versions unknown: the lookup failed"
}

func (f hoverFacts) uncheckedLine() string {
	if f.exposed || f.checkErr == nil {
		return ""
	}
	switch {
	case errors.Is(f.checkErr, analysis.ErrRuntimeVersion):
		return "Vulnerabilities unknown: the installed version could not be found"
	case errors.Is(f.checkErr, domain.ErrRateLimited):
		return "Vulnerabilities unknown: the vulnerability database limits requests"
	case errors.Is(f.checkErr, domain.ErrNetwork), errors.Is(f.checkErr, domain.ErrTimeout):
		return "Vulnerabilities unknown: the vulnerability database could not be reached"
	}
	return "Vulnerabilities unknown: the check failed"
}

func (f hoverFacts) installedLine(now time.Time) string {
	if !f.resolved || f.dep.Spec.Package.Name == "" {
		return ""
	}
	switch f.installed.Status {
	case domain.LockfileStatusFound:
		if f.installed.Version == "" {
			return ""
		}
		return "Installed version: " + f.installed.Version + f.published(f.installed.Version, now)
	case domain.LockfileStatusAmbiguous:
		names := []string{}
		for _, path := range f.installed.Lockfiles {
			names = append(names, inlineCode(filepath.Base(path)))
		}
		return "Installed version unknown: several lock-files (" + strings.Join(names, ", ") +
			") and no package manager named in the manifest to choose between them"
	case domain.LockfileStatusMissing:
	}
	return ""
}

func (f hoverFacts) published(version string, now time.Time) string {
	at, ok := f.details.Published[version]
	if !ok {
		return ""
	}
	return " (published " + TimeAgo(at, now) + ")"
}

func (f hoverFacts) links() string {
	links := []string{}
	if f.details.Homepage != "" {
		links = append(links, markdownLink("Homepage", f.details.Homepage))
	}
	if f.details.Page != "" {
		links = append(links, markdownLink(string(f.dep.Spec.Package.Ecosystem), f.details.Page))
	}
	return strings.Join(links, " · ")
}

func TimeAgo(at, now time.Time) string {
	elapsed := now.Sub(at)
	switch {
	case elapsed < time.Minute:
		return "just now"
	case elapsed < time.Hour:
		return countOf(int(elapsed/time.Minute), "minute") + " ago"
	case elapsed < day:
		return countOf(int(elapsed/time.Hour), "hour") + " ago"
	case elapsed < month:
		return countOf(int(elapsed/day), "day") + " ago"
	case elapsed < year:
		return countOf(int(elapsed/month), "month") + " ago"
	default:
		return countOf(int(elapsed/year), "year") + " ago"
	}
}

func countOf(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

func markdownLink(text, url string) string {
	return "[" + text + "](<" + url + ">)"
}

func inlineCode(s string) string {
	return "`" + s + "`"
}
