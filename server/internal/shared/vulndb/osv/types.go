package osv

import (
	"encoding/json"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
)

type Config struct {
	Client     *httpclient.Client
	BaseURL    string
	Ecosystems map[domain.Ecosystem]string
	Queries    cache.Config
	Records    cache.Config
}

type Source struct {
	client     *httpclient.Client
	baseURL    string
	ecosystems map[domain.Ecosystem]string
	queries    *cache.Cache[[]vulnRef]
	records    *cache.Cache[record]
}

type batchRequest struct {
	Queries []query `json:"queries"`
}

type query struct {
	Package   packageRef `json:"package"`
	Version   string     `json:"version"`
	PageToken string     `json:"page_token,omitempty"`
}

type packageRef struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type batchResponse struct {
	Results []queryResult `json:"results"`
}

type queryResult struct {
	Vulns         []vulnRef `json:"vulns"`
	NextPageToken string    `json:"next_page_token"`
}

type vulnRef struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
}

type pendingQuery struct {
	index     int
	pageToken string
}

type record struct {
	ID               string           `json:"id"`
	Aliases          []string         `json:"aliases"`
	Summary          string           `json:"summary"`
	Withdrawn        string           `json:"withdrawn"`
	Affected         []affected       `json:"affected"`
	References       []reference      `json:"references"`
	DatabaseSpecific databaseSpecific `json:"database_specific"`
}

type affected struct {
	Package  packageRef     `json:"package"`
	Ranges   []versionRange `json:"ranges"`
	Versions []string       `json:"versions"`
}

type versionRange struct {
	Type   string  `json:"type"`
	Events []event `json:"events"`
}

type event struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

type reference struct {
	URL string `json:"url"`
}

type databaseSpecific struct {
	Severity json.RawMessage `json:"severity"`
}

type recordResult struct {
	record record
	err    error
}

type aliasGroup struct {
	ids     map[string]bool
	members []domain.Vulnerability
}
