package analysis_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/analysis"
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func TestVersionChecksReportLatestVersions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		analyzer, rec := newAnalyzer(testConfig(settledClock(), newRegistry()))

		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()

		rec.assertVersions(t, 1)
		assertVersionChecks(t, analyzer, packageKey, 1, []wantLookup{
			{name: "react", latest: reactLatest},
			{name: "vue", latest: vueLatest},
		})
	})
}

func TestVersionChecksCoverOnlyVersionConstraints(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registry := newRegistry()
		analyzer, _ := newAnalyzer(testConfig(settledClock(), registry))

		mustAnalyze(t, analyzer, packagePath, 1, "other specs")
		synctest.Wait()

		registry.assertCalls(t, "react")
		assertVersionChecks(t, analyzer, packageKey, 1, []wantLookup{
			{name: "react", latest: reactLatest},
		})
	})
}

func TestLookupFailureStaysWithItsDependency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		analyzer, rec := newAnalyzer(testConfig(settledClock(), newRegistry()))

		mustAnalyze(t, analyzer, packagePath, 1, "failures")
		synctest.Wait()

		rec.assertVersions(t, 1)
		assertVersionChecks(t, analyzer, packageKey, 1, []wantLookup{
			{name: "react", latest: reactLatest},
			{name: "left-pad", err: domain.ErrNotFound},
			{name: "private", err: domain.ErrUnauthorized},
			{name: "vue", err: domain.ErrParse},
		})
	})
}

func TestVersionChecksAvoidDeprecatedVersions(t *testing.T) {
	tests := []struct {
		name       string
		text       string
		deprecated map[string][]string
		want       wantLookup
	}{
		{
			name:       "newest version deprecated",
			text:       "react only",
			deprecated: map[string][]string{"react": {"19.0.0"}},
			want:       wantLookup{name: "react", latest: domain.LatestVersions{Stable: "18.3.1", Compatible: "18.3.1", SameMajor: "18.3.1"}},
		},
		{
			name:       "every version the requirement allows deprecated",
			text:       "lint only",
			deprecated: map[string][]string{"lint": {"9.39.1", "9.39.4"}},
			want: wantLookup{name: "lint", latest: domain.LatestVersions{
				Stable: "10.13.0", Compatible: "9.39.4", SameMajor: "9.39.4", StableOutsideRequirement: true,
			}},
		},
		{
			name:       "every version deprecated",
			text:       "old only",
			deprecated: map[string][]string{"old": {"1.0.0", "1.1.0"}},
			want:       wantLookup{name: "old", latest: domain.LatestVersions{Stable: "1.1.0", Compatible: "1.1.0", SameMajor: "1.1.0"}},
		},
		{
			name:       "newest pre-release deprecated",
			text:       "next only",
			deprecated: map[string][]string{"next": {"2.0.0-rc.2"}},
			want: wantLookup{name: "next", latest: domain.LatestVersions{
				Stable: "1.1.0", Compatible: "1.1.0", SameMajor: "1.1.0", Prerelease: "2.0.0-rc.1", PrereleaseOutsideRequirement: true,
			}},
		},
		{
			name:       "every pre-release deprecated",
			text:       "next only",
			deprecated: map[string][]string{"next": {"2.0.0-rc.1", "2.0.0-rc.2"}},
			want:       wantLookup{name: "next", latest: domain.LatestVersions{Stable: "1.1.0", Compatible: "1.1.0", SameMajor: "1.1.0"}},
		},
		{
			name:       "every stable version deprecated",
			text:       "next only",
			deprecated: map[string][]string{"next": {"1.0.0", "1.1.0"}},
			want: wantLookup{name: "next", latest: domain.LatestVersions{
				Stable: "1.1.0", Compatible: "1.1.0", SameMajor: "1.1.0", Prerelease: "2.0.0-rc.2", PrereleaseOutsideRequirement: true,
			}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				registry := newRegistry()
				registry.deprecated = tt.deprecated
				analyzer, _ := newAnalyzer(testConfig(settledClock(), registry))

				mustAnalyze(t, analyzer, packagePath, 1, tt.text)
				synctest.Wait()

				assertVersionChecks(t, analyzer, packageKey, 1, []wantLookup{tt.want})
			})
		})
	}
}

func TestVersionChecksLocateWrittenVersion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		analyzer, _ := newAnalyzer(testConfig(settledClock(), newRegistry()))

		mustAnalyze(t, analyzer, packagePath, 1, "written")
		synctest.Wait()

		lookups, _ := analyzer.VersionChecks(packageKey, 1)
		want := []struct {
			name     string
			editable bool
			version  domain.ByteRange
		}{
			{name: "caret", editable: true, version: domain.ByteRange{Start: 41, End: 47}},
			{name: "spaced", editable: true, version: domain.ByteRange{Start: 63, End: 69}},
			{name: "alias", editable: true, version: domain.ByteRange{Start: 93, End: 99}},
			{name: "range", editable: false},
			{name: "escaped", editable: false},
		}
		if len(lookups) != len(want) {
			t.Fatalf("VersionChecks = %d entries, want %d", len(lookups), len(want))
		}
		for i, w := range want {
			got := lookups[i]
			if got.Dependency.Name != w.name || got.VersionEditable != w.editable || got.VersionRange != w.version {
				t.Errorf("lookup %d = {%s editable %v %+v}, want {%s editable %v %+v}",
					i, got.Dependency.Name, got.VersionEditable, got.VersionRange, w.name, w.editable, w.version)
			}
		}
	})
}

func TestPackageDeclaredTwiceIsFetchedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registry := newRegistry()
		analyzer, _ := newAnalyzer(testConfig(settledClock(), registry))

		mustAnalyze(t, analyzer, packagePath, 1, "declared twice")
		synctest.Wait()

		registry.assertCalls(t, "react")
		assertVersionChecks(t, analyzer, packageKey, 1, []wantLookup{
			{name: "react", latest: reactLatest},
			{name: "react-legacy", latest: domain.LatestVersions{Stable: "19.0.0", Compatible: "17.0.2", SameMajor: "17.0.2", StableOutsideRequirement: true}},
		})
	})
}

func TestFastPackagesShowWhileSlowOneLoads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := settledClock()
		clock.tick = make(chan struct{})
		registry := newRegistry()
		registry.slow = map[string]chan struct{}{"react": make(chan struct{})}
		analyzer, rec := newAnalyzer(testConfig(clock, registry))

		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()
		close(clock.tick)
		synctest.Wait()

		rec.assertVersions(t, 1)
		assertVersionChecks(t, analyzer, packageKey, 1, []wantLookup{{name: "vue", latest: vueLatest}})

		close(registry.slow["react"])
		synctest.Wait()

		rec.assertVersions(t, 1, 1)
		assertVersionChecks(t, analyzer, packageKey, 1, []wantLookup{{name: "react", latest: reactLatest}, {name: "vue", latest: vueLatest}})
	})
}

func TestStoresWithinOneIntervalShareANotification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := settledClock()
		clock.tick = make(chan struct{})
		registry := newRegistry()
		registry.slow = map[string]chan struct{}{}
		for _, name := range []string{"a", "b", "c", "d"} {
			registry.slow[name] = make(chan struct{})
		}
		analyzer, rec := newAnalyzer(testConfig(clock, registry))
		mustAnalyze(t, analyzer, packagePath, 1, "five packages")
		synctest.Wait()

		for _, name := range []string{"a", "b", "c"} {
			close(registry.slow[name])
			synctest.Wait()
		}
		rec.assertVersions(t)
		close(clock.tick)
		synctest.Wait()

		rec.assertVersions(t, 1)
		if lookups, _ := analyzer.VersionChecks(packageKey, 1); len(lookups) != 4 {
			t.Errorf("VersionChecks after the first notification = %d entries, want e and the three released", len(lookups))
		}

		close(registry.slow["d"])
		synctest.Wait()
		if lookups, _ := analyzer.VersionChecks(packageKey, 1); len(lookups) != 5 {
			t.Errorf("VersionChecks at the end = %d entries, want 5", len(lookups))
		}
	})
}

func TestNotificationsStayAnIntervalApartUpToTheLast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := settledClock()
		clock.tick = make(chan struct{})
		registry := newRegistry()
		registry.slow = map[string]chan struct{}{"react": make(chan struct{})}
		analyzer, rec := newAnalyzer(testConfig(clock, registry))
		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()

		clock.tick <- struct{}{}
		synctest.Wait()
		rec.assertVersions(t, 1)

		close(registry.slow["react"])
		synctest.Wait()
		rec.assertVersions(t, 1)

		clock.tick <- struct{}{}
		synctest.Wait()
		rec.assertVersions(t, 1, 1)
		assertVersionChecks(t, analyzer, packageKey, 1, []wantLookup{{name: "react", latest: reactLatest}, {name: "vue", latest: vueLatest}})
	})
}

func TestLookupForgetsRemovedRequirements(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registry := newRegistry()
		analyzer, _ := newAnalyzer(testConfig(settledClock(), registry))
		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()
		mustAnalyze(t, analyzer, packagePath, 2, "react only")
		synctest.Wait()
		registry.slow = map[string]chan struct{}{"vue": make(chan struct{})}

		mustAnalyze(t, analyzer, packagePath, 3, "constraints")
		synctest.Wait()

		assertVersionChecks(t, analyzer, packageKey, 3, []wantLookup{{name: "react", latest: reactLatest}})
		analyzer.Forget(packageKey)
	})
}

func TestLookupFailuresAreLoggedOncePerRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		cfg := testConfig(settledClock(), newRegistry())
		cfg.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		analyzer, _ := newAnalyzer(cfg)

		mustAnalyze(t, analyzer, packagePath, 1, "failures")
		synctest.Wait()

		for _, pkg := range []string{"left-pad", "private", "vue"} {
			if n := strings.Count(logs.String(), "package="+pkg+" "); n != 1 {
				t.Errorf("%s logged %d times, want once:\n%s", pkg, n, logs.String())
			}
		}
		if strings.Contains(logs.String(), "package=react ") {
			t.Errorf("react looked up fine but was logged:\n%s", logs.String())
		}
	})
}

func TestLookupWaitsUntilDocumentSettles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := pendingClock()
		registry := newRegistry()
		analyzer, rec := newAnalyzer(testConfig(clock, registry))

		mustAnalyze(t, analyzer, packagePath, 1, "react only")
		mustAnalyze(t, analyzer, packagePath, 2, "constraints")
		mustAnalyze(t, analyzer, packagePath, 3, "constraints")
		synctest.Wait()

		registry.assertCalls(t)
		if lookups, ok := analyzer.VersionChecks(packageKey, 3); !ok || len(lookups) != 0 {
			t.Errorf("VersionChecks before the document settled = %+v (ok %v), want none", lookups, ok)
		}

		clock.settle()
		synctest.Wait()

		registry.assertCalls(t, "react", "vue")
		rec.assertVersions(t, 3)
		clock.assertWaitedDebounce(t, 3)
	})
}

func TestOlderLookupDoesNotOverwriteNewer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registry := newRegistry()
		registry.holdFirst = make(chan struct{})
		analyzer, rec := newAnalyzer(testConfig(settledClock(), registry))
		reactOnly := []wantLookup{{name: "react", latest: reactLatest}}

		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()
		mustAnalyze(t, analyzer, packagePath, 2, "react only")
		synctest.Wait()

		rec.assertVersions(t, 2)
		assertVersionChecks(t, analyzer, packageKey, 2, reactOnly)

		close(registry.holdFirst)
		synctest.Wait()

		rec.assertVersions(t, 2)
		assertVersionChecks(t, analyzer, packageKey, 2, reactOnly)
	})
}

func TestVersionChecksSurviveEditsElsewhere(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registry := newRegistry()
		analyzer, _ := newAnalyzer(testConfig(settledClock(), registry))
		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()
		registry.hold = make(chan struct{})

		mustAnalyze(t, analyzer, packagePath, 2, "react changed")
		synctest.Wait()

		assertVersionChecks(t, analyzer, packageKey, 2, []wantLookup{{name: "vue", latest: vueLatest}})
		if lookups, _ := analyzer.VersionChecks(packageKey, 2); lookups[0].Dependency.NameRange != movedVue.NameRange {
			t.Errorf("vue range = %+v, want the range of version 2 %+v", lookups[0].Dependency.NameRange, movedVue.NameRange)
		}

		close(registry.hold)
		synctest.Wait()

		assertVersionChecks(t, analyzer, packageKey, 2, []wantLookup{
			{name: "react", latest: domain.LatestVersions{Stable: "19.0.0", Compatible: "19.0.0"}},
			{name: "vue", latest: vueLatest},
		})
	})
}

func TestVersionChecksSurviveFailedParse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registry := newRegistry()
		analyzer, _ := newAnalyzer(testConfig(settledClock(), registry))
		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()
		registry.hold = make(chan struct{})

		if err := analyzer.Analyze(t.Context(), document(packagePath, 2, "broken")); !errors.Is(err, domain.ErrParse) {
			t.Fatalf("Analyze error = %v, want ErrParse", err)
		}
		mustAnalyze(t, analyzer, packagePath, 3, "constraints")
		synctest.Wait()

		assertVersionChecks(t, analyzer, packageKey, 3, []wantLookup{{name: "react", latest: reactLatest}, {name: "vue", latest: vueLatest}})
		analyzer.Forget(packageKey)
	})
}

func TestFailedParseKeepsUntouchedDeclarations(t *testing.T) {
	tests := []struct {
		name  string
		edits []string
		want  map[string]int
	}{
		{
			name:  "character typed after a spec",
			edits: []string{`{"react":"^18.0.0"x,"vue":"~3.4.0"}`},
			want:  map[string]int{"react": 1, "vue": 20},
		},
		{
			name:  "closing quote of a spec deleted",
			edits: []string{`{"react":"^18.0.0,"vue":"~3.4.0"}`},
			want:  map[string]int{"vue": 18},
		},
		{
			name:  "comma between declarations deleted",
			edits: []string{`{"react":"^18.0.0""vue":"~3.4.0"}`},
			want:  map[string]int{"react": 1, "vue": 18},
		},
		{
			name:  "character typed before the first declaration",
			edits: []string{`{x"react":"^18.0.0","vue":"~3.4.0"}`},
			want:  map[string]int{"react": 2, "vue": 20},
		},
		{
			name:  "last spec broken",
			edits: []string{`{"react":"^18.0.0","vue":"~3.4.0}`},
			want:  map[string]int{"react": 1},
		},
		{
			name:  "several broken versions in a row",
			edits: []string{`{"react":"^18.0.0"x,"vue":"~3.4.0"}`, `{"react":"^18.0.0"xy,"vue":"~3.4.0"}`},
			want:  map[string]int{"react": 1, "vue": 21},
		},
		{
			name:  "whole text replaced",
			edits: []string{`[1, 2`},
			want:  map[string]int{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				analyzer, rec := newAnalyzer(testConfig(settledClock(), newRegistry()))
				mustAnalyze(t, analyzer, packagePath, 1, compactText)
				synctest.Wait()

				version := int32(1)
				for _, text := range tt.edits {
					version++
					if err := analyzer.Analyze(t.Context(), document(packagePath, version, text)); !errors.Is(err, domain.ErrParse) {
						t.Fatalf("Analyze error = %v, want ErrParse", err)
					}
				}
				synctest.Wait()

				lookups, ok := analyzer.VersionChecks(packageKey, version)
				if !ok {
					t.Fatalf("VersionChecks(%d) not available", version)
				}
				got := map[string]int{}
				for _, lookup := range lookups {
					got[lookup.Dependency.Name] = lookup.Dependency.NameRange.Start
					if offset := lookup.Dependency.NameRange.Start - declaredStart(lookup.Dependency.Name); lookup.VersionRange.Start != declaredVersionStart(lookup.Dependency.Name)+offset {
						t.Errorf("%s version range %+v did not move with its name", lookup.Dependency.Name, lookup.VersionRange)
					}
				}
				if !maps.Equal(got, tt.want) {
					t.Errorf("kept declarations (name start) = %v, want %v", got, tt.want)
				}
				rec.assertVersions(t, 1)
			})
		})
	}
}

func TestForgetDropsVersionChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registry := newRegistry()
		analyzer, _ := newAnalyzer(testConfig(settledClock(), registry))
		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()
		registry.hold = make(chan struct{})

		analyzer.Forget(packageKey)
		mustAnalyze(t, analyzer, packagePath, 1, "constraints")
		synctest.Wait()

		if lookups, ok := analyzer.VersionChecks(packageKey, 1); !ok || len(lookups) != 0 {
			t.Errorf("VersionChecks after Forget = %+v (ok %v), want none", lookups, ok)
		}
		analyzer.Forget(packageKey)
	})
}

func TestLookupOutlivesAnalyzeContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		analyzer, rec := newAnalyzer(testConfig(settledClock(), newRegistry()))
		ctx, cancel := context.WithCancel(t.Context())

		if err := analyzer.Analyze(ctx, document(packagePath, 1, "react only")); err != nil {
			t.Fatalf("Analyze error = %v", err)
		}
		cancel()
		synctest.Wait()

		rec.assertVersions(t, 1)
	})
}

func TestLookupIsCancelled(t *testing.T) {
	tests := []struct {
		name      string
		supersede func(t *testing.T, analyzer *analysis.Analyzer)
	}{
		{
			name:      "by Forget",
			supersede: func(_ *testing.T, analyzer *analysis.Analyzer) { analyzer.Forget(packageKey) },
		},
		{
			name: "by a failed parse",
			supersede: func(t *testing.T, analyzer *analysis.Analyzer) {
				if err := analyzer.Analyze(t.Context(), document(packagePath, 2, "broken")); !errors.Is(err, domain.ErrParse) {
					t.Fatalf("Analyze error = %v, want ErrParse", err)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				registry := newRegistry()
				registry.hold = make(chan struct{})
				cfg := testConfig(settledClock(), registry)
				cfg.MaxFetches = 1
				analyzer, rec := newAnalyzer(cfg)

				mustAnalyze(t, analyzer, packagePath, 1, "constraints")
				synctest.Wait()
				registry.assertInFlight(t, 1)

				tt.supersede(t, analyzer)
				synctest.Wait()

				registry.assertInFlight(t, 0)
				rec.assertVersions(t)
				if _, ok := analyzer.VersionChecks(packageKey, 1); ok {
					t.Error("VersionChecks ready for a cancelled lookup")
				}
			})
		})
	}
}

func TestFetchLimitIsSharedAcrossDocuments(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registry := newRegistry()
		registry.hold = make(chan struct{})
		cfg := testConfig(settledClock(), registry)
		cfg.MaxFetches = 2
		analyzer, rec := newAnalyzer(cfg)

		mustAnalyze(t, analyzer, packagePath, 1, "five packages")
		mustAnalyze(t, analyzer, otherPath, 1, "five packages")
		synctest.Wait()
		registry.assertInFlight(t, 2)

		close(registry.hold)
		synctest.Wait()

		if registry.maxInFlight != 2 {
			t.Errorf("max fetches in flight = %d, want 2", registry.maxInFlight)
		}
		rec.assertVersions(t, 1, 1)
		for _, key := range []string{packageKey, otherKey} {
			if lookups, ok := analyzer.VersionChecks(key, 1); !ok || len(lookups) != 5 {
				t.Errorf("VersionChecks(%s) = %d entries (ready %v), want 5", key, len(lookups), ok)
			}
		}
	})
}

func TestDefaultClock(t *testing.T) {
	clock := analysis.DefaultConfig(slog.New(slog.DiscardHandler), []domain.Language{}).Clock

	t.Run("sleep waits for the duration", func(t *testing.T) {
		start := time.Now()
		if err := clock.Sleep(t.Context(), time.Millisecond); err != nil {
			t.Fatalf("Sleep error = %v", err)
		}
		if elapsed := time.Since(start); elapsed < time.Millisecond {
			t.Errorf("Sleep returned after %v", elapsed)
		}
	})

	t.Run("sleep returns when the context is done", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		if err := clock.Sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
			t.Errorf("Sleep error = %v, want context.Canceled", err)
		}
	})
}
