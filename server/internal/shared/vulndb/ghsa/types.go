package ghsa

import (
	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/cache"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
)

type Config struct {
	Client       *httpclient.Client
	BaseURL      string
	Repositories map[domain.Package]string
	Versions     map[domain.Ecosystem]domain.VersionScheme
	Advisories   cache.Config
}

type Source struct {
	client       *httpclient.Client
	baseURL      string
	repositories map[domain.Package]string
	versions     map[domain.Ecosystem]domain.VersionScheme
	advisories   *cache.Cache[[]advisory]
}

type advisory struct {
	vulnerability domain.Vulnerability
	ranges        [][]comparison
	err           error
}

type branch struct {
	major int
	minor int
}

type comparison struct {
	operator operator
	version  string
}

type advisoryDocument struct {
	GHSAID          string            `json:"ghsa_id"`
	CVEID           string            `json:"cve_id"`
	HTMLURL         string            `json:"html_url"`
	Summary         string            `json:"summary"`
	Severity        string            `json:"severity"`
	WithdrawnAt     string            `json:"withdrawn_at"`
	Identifiers     []identifier      `json:"identifiers"`
	Vulnerabilities []affectedPackage `json:"vulnerabilities"`
}

type identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type affectedPackage struct {
	VulnerableVersionRange string `json:"vulnerable_version_range"`
}
