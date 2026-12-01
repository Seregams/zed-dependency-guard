package lsp

import (
	"context"
	"slices"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/config"
	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// lookedUp publishes diagnostics and refreshes inlay hints once lookups of the version the client has open
// are stored.
func (s *Server) lookedUp(ctx context.Context, key string, version int32) {
	if doc, ok := s.documents.Get(key); ok && doc.Version == version {
		s.publishFindings(ctx, doc)
		s.refreshInlayHints(ctx)
	}
}

func (s *Server) refreshInlayHints(ctx context.Context) {
	if !s.clientSupport().inlayHintRefresh {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, inlayHintRefreshWait)
	defer cancel()
	if err := s.connection().Call(ctx, methodInlayHintRefresh, nil).Await(ctx, nil); err != nil {
		s.logger.Warn("refresh inlay hints", "error", err)
	}
}

func (s *Server) lookups(key string, version int32) []analysis.Lookup {
	lookups, _ := s.analyzer.Lookups(key, version)
	if s.currentSettings().Updates.Prereleases {
		return lookups
	}
	for i := range lookups {
		lookups[i].Latest.Prerelease, lookups[i].Latest.PrereleaseIsNewer = "", false
	}
	return lookups
}

func (s *Server) suggestedUpdates(key string, version int32) []analysis.Lookup {
	settings := s.currentSettings()
	if !settings.Updates.Enabled {
		return []analysis.Lookup{}
	}
	now := s.clock.Now()
	return slices.DeleteFunc(s.lookups(key, version), func(lookup analysis.Lookup) bool {
		_, ignored := updatesIgnore(settings, lookup.Dependency, now)
		return ignored
	})
}

func updatesIgnore(settings config.Settings, dep domain.Dependency, now time.Time) (config.PackageIgnore, bool) {
	for _, ignore := range settings.Updates.Ignore {
		if (ignore.Package == dep.Name || ignore.Package == dep.Spec.Package.Name) && ignore.ActiveAt(now) {
			return ignore, true
		}
	}
	return config.PackageIgnore{}, false
}
