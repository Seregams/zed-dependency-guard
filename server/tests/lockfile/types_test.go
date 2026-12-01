package lockfile_test

import (
	"sync"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

type goldenInstalled struct {
	All      []goldenPackage  `json:"all"`
	TopLevel []goldenTopLevel `json:"topLevel"`
}

type goldenPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

type goldenTopLevel struct {
	Dependency string `json:"dependency"`
	Name       string `json:"name"`
	Version    string `json:"version"`
}

type countingParser struct {
	parser domain.LockfileParser
	mu     sync.Mutex
	calls  int
}
