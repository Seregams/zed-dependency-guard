package php

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
)

func (r *Registry) downloadPHP(ctx context.Context) (releases, error) {
	body, err := r.client.Get(ctx, httpclient.Request{URL: r.releasesURL})
	if err != nil {
		return releases{}, fmt.Errorf("download: %w", err)
	}
	var document map[string]phpRelease
	if err := json.Unmarshal(body, &document); err != nil {
		return releases{}, fmt.Errorf("decode: %w: %w", domain.ErrParse, err)
	}

	published := map[string]time.Time{}
	for version, release := range document {
		if at, err := time.Parse(phpReleaseDateLayout, release.Date); err == nil {
			published[version] = at
		}
	}
	return releases{
		metadata: domain.PackageMetadata{Versions: slices.Sorted(maps.Keys(document)), Deprecated: []string{}, Tags: map[string]string{}},
		details:  domain.PackageDetails{Homepage: Homepage, Published: published},
	}, nil
}
