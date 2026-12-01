package analysis

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/clock"
)

func DefaultConfig(logger *slog.Logger, languages []domain.Language) Config {
	return Config{
		Languages:      languages,
		Logger:         logger,
		Clock:          clock.System{},
		Debounce:       defaultDebounce,
		NotifyInterval: defaultNotifyInterval,
		MaxFetches:     defaultMaxFetches,
	}
}

func New(cfg Config, onResultsStored func(ctx context.Context, key string, version int32)) *Analyzer {
	cfg.Languages = slices.Clone(cfg.Languages)
	return &Analyzer{
		cfg:             cfg,
		onResultsStored: onResultsStored,
		slots:           make(chan struct{}, max(cfg.MaxFetches, 1)),
		settings:        defaultSettings,
		documents:       map[string]*documentState{},
	}
}

func (a *Analyzer) Configure(settings Settings) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings = settings
	if !settings.CheckVulnerabilities {
		for _, state := range a.documents {
			state.vulnerable, state.unchecked = map[requirement]vulnerableVersion{}, map[requirement]uncheckedVersion{}
		}
	}
}

func (a *Analyzer) Supports(path string) bool {
	_, ok := a.languageFor(path)
	return ok
}

func (a *Analyzer) Analyze(ctx context.Context, doc Document) error {
	language, ok := a.languageFor(doc.Source.Path)
	if !ok {
		return fmt.Errorf("analyze %s: %w", doc.Source.Path, ErrUnsupportedDocument)
	}
	manifest, err := language.Manifests.Parse(ctx, doc.Source)

	a.mu.Lock()
	defer a.mu.Unlock()
	a.cancelCheck(doc.Key)
	a.generation++
	if err != nil {
		a.carryOverUntouched(doc)
		return fmt.Errorf("analyze %s version %d: %w", doc.Key, doc.Version, err)
	}

	checkCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	a.getOrCreateState(doc.Key).snapshot = snapshot{
		version:    doc.Version,
		text:       doc.Source.Text,
		manifest:   manifest,
		language:   language,
		generation: a.generation,
		cancel:     cancel,
	}
	go a.checkVersions(checkCtx, checkRun{
		key:        doc.Key,
		version:    doc.Version,
		generation: a.generation,
		language:   language,
		manifest:   manifest,
		settings:   a.settings,
	})
	return nil
}

func (a *Analyzer) Forget(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cancelCheck(key)
	delete(a.documents, key)
}

func (a *Analyzer) DependencyAt(key string, version int32, offset int) (domain.Dependency, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	state, ok := a.stateAt(key, version)
	if !ok {
		return domain.Dependency{}, false
	}
	for _, dep := range state.snapshot.manifest.Dependencies {
		if dep.NameRange.Start <= offset && offset < dep.SpecRange.End {
			return dep, true
		}
	}
	return domain.Dependency{}, false
}

func (a *Analyzer) VersionChecks(key string, version int32) ([]VersionCheck, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	state, ok := a.stateAt(key, version)
	if !ok {
		return []VersionCheck{}, false
	}
	checks := []VersionCheck{}
	for _, dep := range state.snapshot.manifest.Dependencies {
		if dep.Spec.Kind != domain.SpecKindConstraint {
			continue
		}
		if found, ok := state.versionResults[requirementOf(dep)]; ok {
			checks = append(checks, versionCheckOf(dep, found, state.snapshot.language.Versions))
		}
	}
	return checks, true
}

func (a *Analyzer) Details(ctx context.Context, key string, dep domain.Dependency) (domain.PackageDetails, error) {
	registry, ok := a.registryOf(key)
	if !ok {
		return domain.PackageDetails{}, fmt.Errorf("details for %s: %w", key, ErrNotAnalyzed)
	}
	details, err := registry.FetchDetails(ctx, dep.Spec.Package)
	if err != nil {
		return domain.PackageDetails{}, fmt.Errorf("details of %s: %w", dep.Spec.Package.Name, err)
	}
	return details, nil
}

func (a *Analyzer) registryOf(key string) (domain.Registry, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	state, ok := a.documents[key]
	if !ok {
		return nil, false
	}
	return state.snapshot.language.Registry, true
}

func (a *Analyzer) stateAt(key string, version int32) (*documentState, bool) {
	state, ok := a.documents[key]
	if !ok || state.snapshot.version != version {
		return nil, false
	}
	return state, true
}

func (a *Analyzer) stateOfRun(run checkRun) (*documentState, bool) {
	state, ok := a.documents[run.key]
	if !ok || state.snapshot.generation != run.generation {
		return nil, false
	}
	return state, true
}

func (a *Analyzer) getOrCreateState(key string) *documentState {
	state, ok := a.documents[key]
	if !ok {
		state = &documentState{
			versionResults: map[requirement]versionResult{},
			vulnerable:     map[requirement]vulnerableVersion{},
			unchecked:      map[requirement]uncheckedVersion{},
		}
		a.documents[key] = state
	}
	return state
}

func (a *Analyzer) cancelCheck(key string) {
	if state, ok := a.documents[key]; ok {
		state.snapshot.cancel()
	}
}

func (a *Analyzer) languageFor(path string) (domain.Language, bool) {
	for _, language := range a.cfg.Languages {
		if language.Manifests.Supports(path) {
			return language, true
		}
	}
	return domain.Language{}, false
}
