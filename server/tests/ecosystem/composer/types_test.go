package composer_test

import (
	"sync"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

type fakePHP struct {
	version string
	err     error
	mu      sync.Mutex
	calls   int
}

type fakeVulnerabilities struct {
	reports map[domain.PackageVersion]domain.VulnerabilityReport
	err     error
	mu      sync.Mutex
	asked   [][]domain.PackageVersion
}
