package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/httpclient"
)

func (s *Source) queryRefs(ctx context.Context, packages []domain.PackageVersion) ([][]vulnRef, error) {
	refs := make([][]vulnRef, 0, len(packages))
	for chunk := range slices.Chunk(packages, maxQueriesPerBatch) {
		chunkRefs, err := s.queryChunk(ctx, chunk)
		if err != nil {
			return nil, err
		}
		refs = append(refs, chunkRefs...)
	}
	return refs, nil
}

// queryChunk asks again the queries that got a page token, at most maxBatchPages times.
func (s *Source) queryChunk(ctx context.Context, packages []domain.PackageVersion) ([][]vulnRef, error) {
	refs := make([][]vulnRef, len(packages))
	for i := range refs {
		refs[i] = []vulnRef{}
	}
	pending := make([]pendingQuery, len(packages))
	for i := range packages {
		pending[i] = pendingQuery{index: i}
	}

	for page := 1; len(pending) > 0; page++ {
		if page > maxBatchPages {
			return nil, fmt.Errorf("osv query batch: %w: still paging after %d requests", domain.ErrParse, maxBatchPages)
		}
		queries := make([]query, len(pending))
		for j, p := range pending {
			pkg := packages[p.index]
			queries[j] = query{Package: s.packageRef(pkg.Package), Version: pkg.Version, PageToken: p.pageToken}
		}
		results, err := s.queryBatch(ctx, queries)
		if err != nil {
			return nil, err
		}

		next := []pendingQuery{}
		for j, result := range results {
			i := pending[j].index
			refs[i] = append(refs[i], result.Vulns...)
			if result.NextPageToken != "" {
				next = append(next, pendingQuery{index: i, pageToken: result.NextPageToken})
			}
		}
		pending = next
	}

	for i := range refs {
		slices.SortFunc(refs[i], compareRefs)
		refs[i] = slices.Compact(refs[i])
	}
	return refs, nil
}

func (s *Source) queryBatch(ctx context.Context, queries []query) ([]queryResult, error) {
	body, err := json.Marshal(batchRequest{Queries: queries})
	if err != nil {
		return nil, fmt.Errorf("encode osv query batch: %w", err)
	}
	answer, err := s.client.Post(ctx, httpclient.Request{
		URL:    s.baseURL + queryBatchPath,
		Header: http.Header{contentTypeHeader: []string{jsonContentType}},
	}, body)
	if err != nil {
		return nil, fmt.Errorf("osv query batch: %w", err)
	}

	var response batchResponse
	if err := json.Unmarshal(answer, &response); err != nil {
		return nil, fmt.Errorf("decode osv query batch: %w: %w", domain.ErrParse, err)
	}
	if len(response.Results) != len(queries) {
		return nil, fmt.Errorf("decode osv query batch: %w: %d results for %d queries",
			domain.ErrParse, len(response.Results), len(queries))
	}
	for _, result := range response.Results {
		if slices.ContainsFunc(result.Vulns, func(vuln vulnRef) bool { return vuln.ID == "" }) {
			return nil, fmt.Errorf("decode osv query batch: %w: vulnerability without an id", domain.ErrParse)
		}
	}
	return response.Results, nil
}
