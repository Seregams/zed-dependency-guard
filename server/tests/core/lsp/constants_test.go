package lsp_test

import (
	"errors"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

const (
	testTimeout        = 5 * time.Second
	testNotifyInterval = 250 * time.Millisecond
)

const (
	hoverGoldens       = "../../testdata/lsp/hover"
	codeActionFixtures = "../../testdata/lsp/codeaction"
	fixtureSuffix      = ".package.json"
	actionsSuffix      = ".actions.golden.txt"
)

const (
	codeServerNotInitialized = -32002
	codeInvalidRequest       = -32600
	codeMethodNotFound       = -32601
	codeInvalidParams        = -32602
	codeRequestCancelled     = -32800
)

var errVersionChecksOff = errors.New("registry lookups are off in this test")

var testNow = time.Date(2026, time.October, 27, 12, 0, 0, 0, time.UTC)

var testRegistry = fakeRegistry{
	versions: map[string][]string{
		"react":  {"17.0.2", "18.2.0", "18.3.1", "19.0.0"},
		"vue":    {"3.4.0", "3.5.13"},
		"lodash": {"3.10.1", "4.17.21"},
		"is-odd": {"3.0.0"},
		"gone":   {"2.0.0"},
	},
	details: map[string]domain.PackageDetails{
		"react": {
			Description: "React is a JavaScript library for building user interfaces.",
			Homepage:    "https://react.dev/",
			Page:        "https://www.npmjs.com/package/react",
			Published: map[string]time.Time{
				"18.3.1": time.Date(2024, time.April, 26, 16, 42, 0, 0, time.UTC),
				"19.0.0": time.Date(2026, time.October, 27, 7, 0, 0, 0, time.UTC),
			},
		},
		"lodash": {
			Description: "Lodash modular utilities: _.chunk, *bold* <tags> [links]\nand `code`.",
			Page:        "https://www.npmjs.com/package/lodash",
			Published: map[string]time.Time{
				"3.10.1":  time.Date(2015, time.August, 4, 6, 5, 6, 0, time.UTC),
				"4.17.21": time.Date(2021, time.February, 20, 15, 42, 16, 0, time.UTC),
			},
		},
		"typescript": {Description: "TypeScript is a language for application scale JavaScript development"},
	},
}
