package lsp

import (
	"context"
	"slices"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/config"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func (s *Server) resultsStored(ctx context.Context, key string, version int32) {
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

func (s *Server) versionChecks(key string, version int32) []analysis.VersionCheck {
	checks, _ := s.analyzer.VersionChecks(key, version)
	if s.currentSettings().Updates.Prereleases {
		return checks
	}
	for i := range checks {
		checks[i].Latest.Prerelease, checks[i].Latest.PrereleaseOutsideRequirement = "", false
	}
	return checks
}

func (s *Server) suggestedUpdates(key string, version int32) []analysis.VersionCheck {
	settings := s.currentSettings()
	if !settings.Updates.Enabled {
		return []analysis.VersionCheck{}
	}
	now := s.clock.Now()
	return slices.DeleteFunc(s.versionChecks(key, version), func(check analysis.VersionCheck) bool {
		_, ignored := updatesIgnore(settings, check.Dependency, now)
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
