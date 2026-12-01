package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/httpclient"
)

// fetchRecords reads records at most maxConcurrentRecordGets at a time. A failed read fails only the packages
// it belongs to.
func (s *Source) fetchRecords(ctx context.Context, refs []vulnRef) (map[vulnRef]recordResult, error) {
	results := make([]recordResult, len(refs))
	slots := make(chan struct{}, maxConcurrentRecordGets)
	var wg sync.WaitGroup
	for i, ref := range refs {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			rec, err := s.records.GetOrFetch(ctx, recordKey(ref), func(ctx context.Context) (record, error) {
				return s.fetchRecord(ctx, ref.ID)
			})
			results[i] = recordResult{record: rec, err: err}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("osv records: %w", err)
	}

	byRef := make(map[vulnRef]recordResult, len(refs))
	for i, ref := range refs {
		byRef[ref] = results[i]
	}
	return byRef, nil
}

func (s *Source) fetchRecord(ctx context.Context, id string) (record, error) {
	body, err := s.client.Get(ctx, httpclient.Request{URL: s.baseURL + recordPath + url.PathEscape(id)})
	if err != nil {
		return record{}, fmt.Errorf("osv record %s: %w", id, err)
	}
	var rec record
	if err := json.Unmarshal(body, &rec); err != nil {
		return record{}, fmt.Errorf("decode osv record %s: %w: %w", id, domain.ErrParse, err)
	}
	if rec.ID == "" {
		return record{}, fmt.Errorf("decode osv record %s: %w: no id", id, domain.ErrParse)
	}
	return rec, nil
}

// translate keeps the affected entries of pkg without GIT ranges, whose bounds are commits. The severity is
// the level database_specific states, as GitHub does; CVSS vectors are not scored.
func translate(rec record, pkg packageRef) domain.Vulnerability {
	vuln := domain.Vulnerability{
		ID:               rec.ID,
		Aliases:          rec.Aliases,
		Summary:          strings.TrimSpace(rec.Summary),
		Severity:         severity(rec.DatabaseSpecific.Severity),
		AffectedRanges:   []domain.AffectedRange{},
		AffectedVersions: []string{},
		References:       []string{},
	}
	for _, entry := range rec.Affected {
		if entry.Package != pkg {
			continue
		}
		for _, r := range entry.Ranges {
			if !rangeTypes[r.Type] {
				continue
			}
			if events := rangeEvents(r.Events); len(events) > 0 {
				vuln.AffectedRanges = append(vuln.AffectedRanges, domain.AffectedRange{Events: events})
			}
		}
		vuln.AffectedVersions = append(vuln.AffectedVersions, entry.Versions...)
	}
	for _, ref := range rec.References {
		if ref.URL != "" {
			vuln.References = append(vuln.References, ref.URL)
		}
	}
	return vuln
}

func rangeEvents(events []event) []domain.RangeEvent {
	translated := []domain.RangeEvent{}
	for _, e := range events {
		switch {
		case e.Introduced == introducedSinceFirst:
			translated = append(translated, domain.RangeEvent{Kind: domain.RangeEventKindIntroduced})
		case e.Introduced != "":
			translated = append(translated, domain.RangeEvent{Kind: domain.RangeEventKindIntroduced, Version: e.Introduced})
		case e.Fixed != "":
			translated = append(translated, domain.RangeEvent{Kind: domain.RangeEventKindFixed, Version: e.Fixed})
		case e.LastAffected != "":
			translated = append(translated, domain.RangeEvent{Kind: domain.RangeEventKindLastAffected, Version: e.LastAffected})
		case e.Limit != "" && !strings.Contains(e.Limit, limitInfinity):
			translated = append(translated, domain.RangeEvent{Kind: domain.RangeEventKindLimit, Version: e.Limit})
		}
	}
	return translated
}

func severity(raw json.RawMessage) domain.Severity {
	var level string
	if json.Unmarshal(raw, &level) != nil {
		return domain.SeverityUnknown
	}
	if known, ok := severityLevels[strings.ToUpper(level)]; ok {
		return known
	}
	return domain.SeverityUnknown
}
