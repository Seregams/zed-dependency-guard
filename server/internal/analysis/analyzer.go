package analysis

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func DefaultConfig(logger *slog.Logger, ecosystems []Ecosystem) Config {
	return Config{
		Ecosystems:     ecosystems,
		Logger:         logger,
		Clock:          systemClock{},
		Debounce:       defaultDebounce,
		NotifyInterval: defaultNotifyInterval,
		MaxFetches:     defaultMaxFetches,
	}
}

func New(cfg Config, onLookedUp func(ctx context.Context, key string, version int32)) *Analyzer {
	cfg.Ecosystems = slices.Clone(cfg.Ecosystems)
	return &Analyzer{
		cfg:        cfg,
		onLookedUp: onLookedUp,
		slots:      make(chan struct{}, max(cfg.MaxFetches, 1)),
		settings:   defaultSettings,
		documents:  map[string]*documentState{},
	}
}

func (a *Analyzer) Configure(settings Settings) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.settings = settings
	if !settings.CheckVulnerabilities {
		for _, state := range a.documents {
			state.exposures, state.unchecked = map[requirement]exposure{}, map[requirement]uncheckedVersion{}
		}
	}
}

func (a *Analyzer) Supports(path string) bool {
	_, ok := a.ecosystemFor(path)
	return ok
}

func (a *Analyzer) Analyze(ctx context.Context, doc Document) error {
	ecosystem, ok := a.ecosystemFor(doc.Source.Path)
	if !ok {
		return fmt.Errorf("analyze %s: %w", doc.Source.Path, ErrUnsupportedDocument)
	}
	manifest, err := ecosystem.Parser.Parse(ctx, doc.Source)

	a.mu.Lock()
	defer a.mu.Unlock()
	a.cancelLookup(doc.Key)
	a.generation++
	if err != nil {
		a.carryOverUntouched(doc)
		return fmt.Errorf("analyze %s version %d: %w", doc.Key, doc.Version, err)
	}

	lookupCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	a.getOrCreateState(doc.Key).snapshot = snapshot{
		version:    doc.Version,
		text:       doc.Source.Text,
		manifest:   manifest,
		ecosystem:  ecosystem,
		generation: a.generation,
		cancel:     cancel,
	}
	go a.lookUp(lookupCtx, lookupRun{
		key:        doc.Key,
		version:    doc.Version,
		generation: a.generation,
		ecosystem:  ecosystem,
		manifest:   manifest,
		settings:   a.settings,
	})
	return nil
}

func (a *Analyzer) Forget(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cancelLookup(key)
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

func (a *Analyzer) Lookups(key string, version int32) ([]Lookup, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	state, ok := a.stateAt(key, version)
	if !ok {
		return []Lookup{}, false
	}
	lookups := []Lookup{}
	for _, dep := range state.snapshot.manifest.Dependencies {
		if dep.Spec.Kind != domain.SpecKindConstraint {
			continue
		}
		if found, ok := state.known[requirementOf(dep)]; ok {
			lookups = append(lookups, lookupOf(dep, found, state.snapshot.ecosystem.Versions))
		}
	}
	return lookups, true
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
	return state.snapshot.ecosystem.Registry, true
}

func (a *Analyzer) stateAt(key string, version int32) (*documentState, bool) {
	state, ok := a.documents[key]
	if !ok || state.snapshot.version != version {
		return nil, false
	}
	return state, true
}

func (a *Analyzer) stateOfRun(run lookupRun) (*documentState, bool) {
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
			known:     map[requirement]outcome{},
			exposures: map[requirement]exposure{},
			unchecked: map[requirement]uncheckedVersion{},
		}
		a.documents[key] = state
	}
	return state
}

func (a *Analyzer) cancelLookup(key string) {
	if state, ok := a.documents[key]; ok {
		state.snapshot.cancel()
	}
}

func (a *Analyzer) ecosystemFor(path string) (Ecosystem, bool) {
	for _, ecosystem := range a.cfg.Ecosystems {
		if ecosystem.Parser.Supports(path) {
			return ecosystem, true
		}
	}
	return Ecosystem{}, false
}
