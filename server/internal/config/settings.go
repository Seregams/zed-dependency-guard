package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
)

func Default() Settings {
	return Settings{
		Updates:         Updates{Enabled: true, Prereleases: false, Diagnostic: LevelOff, Ignore: []PackageIgnore{}},
		Vulnerabilities: Vulnerabilities{Enabled: true, Diagnostic: LevelError, Ignore: []VulnerabilityIgnore{}},
	}
}

func (s Settings) Equal(other Settings) bool {
	return reflect.DeepEqual(s, other)
}

// Parse reads the client's settings. Absent, null, invalid and unknown settings keep their defaults; the
// error lists the invalid and unknown ones, and the settings are usable either way.
func Parse(raw []byte) (Settings, error) {
	settings := Default()
	sections, err := members("settings", raw)
	if err != nil {
		return settings, err
	}
	problems := []error{}
	for _, name := range slices.Sorted(maps.Keys(sections)) {
		switch name {
		case sectionUpdates:
			problems = append(problems, readSection(name, sections[name], settings.Updates.set)...)
		case sectionVulnerabilities:
			problems = append(problems, readSection(name, sections[name], settings.Vulnerabilities.set)...)
		default:
			problems = append(problems, fmt.Errorf("%s: %w", name, ErrUnknownSetting))
		}
	}
	return settings, errors.Join(problems...)
}

func (u *Updates) set(name, path string, value json.RawMessage) error {
	var err error
	switch name {
	case fieldEnabled:
		u.Enabled, err = readBool(path, value, u.Enabled)
	case fieldPrereleases:
		u.Prereleases, err = readBool(path, value, u.Prereleases)
	case fieldDiagnostic:
		u.Diagnostic, err = readLevel(path, value, u.Diagnostic)
	case fieldIgnore:
		u.Ignore, err = readIgnores(path, fieldPackage, value, func(name string, ignore Ignore) PackageIgnore {
			return PackageIgnore{Package: name, Ignore: ignore}
		})
	default:
		err = fmt.Errorf("%s: %w", path, ErrUnknownSetting)
	}
	return err
}

func (v *Vulnerabilities) set(name, path string, value json.RawMessage) error {
	var err error
	switch name {
	case fieldEnabled:
		v.Enabled, err = readBool(path, value, v.Enabled)
	case fieldDiagnostic:
		v.Diagnostic, err = readLevel(path, value, v.Diagnostic)
	case fieldIgnore:
		v.Ignore, err = readIgnores(path, fieldID, value, func(name string, ignore Ignore) VulnerabilityIgnore {
			return VulnerabilityIgnore{ID: name, Ignore: ignore}
		})
	default:
		err = fmt.Errorf("%s: %w", path, ErrUnknownSetting)
	}
	return err
}

func readSection(section string, raw json.RawMessage, set func(name, path string, value json.RawMessage) error) []error {
	fields, err := members(section, raw)
	if err != nil {
		return []error{err}
	}
	problems := []error{}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if err := set(name, section+"."+name, fields[name]); err != nil {
			problems = append(problems, err)
		}
	}
	return problems
}

func members(path string, raw []byte) (map[string]json.RawMessage, error) {
	fields := map[string]json.RawMessage{}
	if isAbsent(raw) {
		return fields, nil
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return map[string]json.RawMessage{}, fmt.Errorf("%s: %w %s, want an object", path, ErrInvalidValue, compact(raw))
	}
	return fields, nil
}

func readBool(path string, value json.RawMessage, current bool) (bool, error) {
	if isAbsent(value) {
		return current, nil
	}
	var read bool
	if err := json.Unmarshal(value, &read); err != nil {
		return current, fmt.Errorf("%s: %w %s, want true or false", path, ErrInvalidValue, compact(value))
	}
	return read, nil
}

func readLevel(path string, value json.RawMessage, current Level) (Level, error) {
	if isAbsent(value) {
		return current, nil
	}
	var read Level
	if err := json.Unmarshal(value, &read); err != nil || !slices.Contains(levels, read) {
		return current, fmt.Errorf("%s: %w %s, want one of %s", path, ErrInvalidValue, compact(value), levelNames())
	}
	return read, nil
}

func isAbsent(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || string(trimmed) == jsonNull
}

func compact(raw []byte) string {
	var out bytes.Buffer
	if err := json.Compact(&out, raw); err != nil {
		return string(bytes.TrimSpace(raw))
	}
	return out.String()
}

func levelNames() string {
	names := []string{}
	for _, level := range levels {
		names = append(names, `"`+string(level)+`"`)
	}
	return strings.Join(names, ", ")
}
