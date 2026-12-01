package npm

import (
	"net/url"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

// classifySpec reads a spec in the order npm-package-arg does; a protocol npm does not know is unsupported.
func classifySpec(name, spec string) domain.Spec {
	switch {
	case strings.HasPrefix(spec, aliasPrefix):
		return aliasSpec(strings.TrimPrefix(spec, aliasPrefix))
	case strings.HasPrefix(spec, workspacePrefix):
		return domain.Spec{Kind: domain.SpecKindWorkspace}
	case hasAnyPrefix(spec, pathPrefixes):
		return domain.Spec{Kind: domain.SpecKindPath}
	case hasAnyPrefix(spec, gitPrefixes):
		return domain.Spec{Kind: domain.SpecKindGit}
	case hasAnyPrefix(spec, httpPrefixes):
		return domain.Spec{Kind: httpSpecKind(spec)}
	case schemePattern.MatchString(spec):
		return domain.Spec{Kind: domain.SpecKindUnsupported}
	case githubShorthandPattern.MatchString(spec):
		return domain.Spec{Kind: domain.SpecKindGit}
	default:
		return registrySpec(name, spec)
	}
}

func aliasSpec(target string) domain.Spec {
	if target == "" {
		return domain.Spec{Kind: domain.SpecKindUnsupported}
	}
	name, requirement := target, ""
	if at := strings.LastIndex(target, "@"); at > 0 {
		name, requirement = target[:at], target[at+1:]
	}
	return registrySpec(name, requirement)
}

func registrySpec(name, requirement string) domain.Spec {
	kind := domain.SpecKindConstraint
	if tagPattern.MatchString(requirement) && !versionStartPattern.MatchString(requirement) {
		kind = domain.SpecKindTag
	}
	return domain.Spec{
		Kind:        kind,
		Package:     domain.Package{Ecosystem: Ecosystem, Name: name},
		Requirement: requirement,
	}
}

func httpSpecKind(spec string) domain.SpecKind {
	u, err := url.Parse(spec)
	if err == nil && (gitHosts[u.Hostname()] || strings.HasSuffix(u.Path, ".git")) {
		return domain.SpecKindGit
	}
	return domain.SpecKindURL
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}
