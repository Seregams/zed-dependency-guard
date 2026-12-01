package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

func (i Ignore) ActiveAt(now time.Time) bool {
	expires := i.Expires()
	return expires.IsZero() || now.Before(expires)
}

// Expires is the start of the day after Until, in local time; zero without an end date.
func (i Ignore) Expires() time.Time {
	if i.Until.IsZero() {
		return time.Time{}
	}
	return time.Date(i.Until.Year, i.Until.Month, i.Until.Day+1, 0, 0, 0, 0, time.Local)
}

func (d Date) IsZero() bool {
	return d == Date{}
}

func (d Date) String() string {
	return fmt.Sprintf("%04d-%02d-%02d", d.Year, d.Month, d.Day)
}

// readIgnores leaves out an entry without a name or with an unreadable date, so a typo never ignores more, or
// for longer, than meant.
func readIgnores[T any](path, nameField string, value json.RawMessage, build func(name string, ignore Ignore) T) ([]T, error) {
	ignores := []T{}
	if isAbsent(value) {
		return ignores, nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(value, &entries); err != nil {
		return ignores, fmt.Errorf("%s: %w %s, want a list", path, ErrInvalidValue, compact(value))
	}
	problems := []error{}
	for i, entry := range entries {
		name, ignore, ok, entryProblems := readIgnore(fmt.Sprintf("%s[%d]", path, i), nameField, entry)
		problems = append(problems, entryProblems...)
		if ok {
			ignores = append(ignores, build(name, ignore))
		}
	}
	return ignores, errors.Join(problems...)
}

func readIgnore(path, nameField string, raw json.RawMessage) (string, Ignore, bool, []error) {
	fields, err := members(path, raw)
	if err != nil {
		return "", Ignore{}, false, []error{err}
	}
	var name string
	ignore, ok, problems := Ignore{}, true, []error{}
	for _, field := range slices.Sorted(maps.Keys(fields)) {
		fieldPath, value := path+"."+field, fields[field]
		switch field {
		case nameField:
			if err := json.Unmarshal(value, &name); err != nil || strings.TrimSpace(name) == "" {
				name = ""
				problems = append(problems, fmt.Errorf("%s: %w %s, want a non-empty string", fieldPath, ErrInvalidValue, compact(value)))
			}
		case fieldReason:
			if err := json.Unmarshal(value, &ignore.Reason); err != nil {
				ignore.Reason = ""
				problems = append(problems, fmt.Errorf("%s: %w %s, want a string", fieldPath, ErrInvalidValue, compact(value)))
			}
		case fieldUntil:
			if ignore.Until, err = readDate(fieldPath, value); err != nil {
				ok, problems = false, append(problems, err)
			}
		default:
			problems = append(problems, fmt.Errorf("%s: %w", fieldPath, ErrUnknownSetting))
		}
	}
	if name == "" {
		ok = false
		if _, present := fields[nameField]; !present {
			problems = append(problems, fmt.Errorf("%s: %w: %s is missing", path, ErrInvalidValue, nameField))
		}
	}
	return strings.TrimSpace(name), ignore, ok, problems
}

func readDate(path string, value json.RawMessage) (Date, error) {
	if isAbsent(value) {
		return Date{}, nil
	}
	var text string
	if err := json.Unmarshal(value, &text); err != nil {
		return Date{}, fmt.Errorf("%s: %w %s, want a date as YYYY-MM-DD", path, ErrInvalidValue, compact(value))
	}
	parsed, err := time.Parse(dateLayout, text)
	if err != nil {
		return Date{}, fmt.Errorf("%s: %w %s, want a date as YYYY-MM-DD", path, ErrInvalidValue, compact(value))
	}
	return Date{Year: parsed.Year(), Month: parsed.Month(), Day: parsed.Day()}, nil
}
