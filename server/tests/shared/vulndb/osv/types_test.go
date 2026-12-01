package osv_test

import (
	"net/http/httptest"
	"sync"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

type osvServer struct {
	*httptest.Server
	ids          map[string][]string
	modified     map[string]string
	pageSize     int
	alwaysPaged  bool
	batchStatus  int
	batchBody    string
	records      map[string]string
	recordStatus map[string]int
	recordDelay  time.Duration
	onRecord     func()
	mu           sync.Mutex
	batches      []batchCall
	gets         []string
	inFlight     int
	maxInFlight  int
}

type batchCall struct {
	method      string
	contentType string
	body        string
	queries     []wireQuery
}

type wireRequest struct {
	Queries []wireQuery `json:"queries"`
}

type wireQuery struct {
	Package   wirePackage `json:"package"`
	Version   string      `json:"version"`
	PageToken string      `json:"page_token"`
}

type wirePackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type wireResponse struct {
	Results []wireResult `json:"results"`
}

type wireResult struct {
	Vulns         []wireVuln `json:"vulns,omitempty"`
	NextPageToken string     `json:"next_page_token,omitempty"`
}

type wireVuln struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

type goldenReport struct {
	Vulnerabilities []domain.Vulnerability `json:"vulnerabilities"`
	Err             string                 `json:"err,omitempty"`
}

type instantClock struct{}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}
