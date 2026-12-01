package analysis

import "github.com/Seregams/zed-dependency-guard/server/internal/domain"

// carryOverUntouched gives a version that failed to parse the declarations of the previous version outside
// the edited region, shifted by the edit. It assumes a.mu is held.
func (a *Analyzer) carryOverUntouched(doc Document) {
	state, ok := a.documents[doc.Key]
	if !ok {
		return
	}
	previous := state.snapshot
	edit := editBetween(previous.text, doc.Source.Text)
	dependencies := []domain.Dependency{}
	for _, dep := range previous.manifest.Dependencies {
		if moved, untouched := edit.move(dep); untouched {
			dependencies = append(dependencies, moved)
		}
	}
	state.snapshot = snapshot{
		version: doc.Version,
		text:    doc.Source.Text,
		manifest: domain.Manifest{
			Path:             previous.manifest.Path,
			PackageManager:   previous.manifest.PackageManager,
			Dependencies:     dependencies,
			PlatformVersions: previous.manifest.PlatformVersions,
		},
		ecosystem:  previous.ecosystem,
		generation: a.generation,
		cancel:     func() {},
	}
}

func editBetween(old, current string) textEdit {
	start := 0
	for start < len(old) && start < len(current) && old[start] == current[start] {
		start++
	}
	oldEnd, newEnd := len(old), len(current)
	for oldEnd > start && newEnd > start && old[oldEnd-1] == current[newEnd-1] {
		oldEnd--
		newEnd--
	}
	return textEdit{start: start, oldEnd: oldEnd, newEnd: newEnd}
}

func (e textEdit) move(dep domain.Dependency) (domain.Dependency, bool) {
	switch {
	case dep.SpecRange.End <= e.start:
		return dep, true
	case dep.NameRange.Start >= e.oldEnd:
		delta := e.newEnd - e.oldEnd
		dep.NameRange = shift(dep.NameRange, delta)
		dep.SpecRange = shift(dep.SpecRange, delta)
		dep.RequirementRange = shift(dep.RequirementRange, delta)
		return dep, true
	default:
		return domain.Dependency{}, false
	}
}

func shift(r domain.ByteRange, delta int) domain.ByteRange {
	if r.Start == r.End {
		return r
	}
	return domain.ByteRange{Start: r.Start + delta, End: r.End + delta}
}
