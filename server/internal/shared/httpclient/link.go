package httpclient

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

func nextPage(base *url.URL, values []string) (string, error) {
	target, ok := nextLink(values)
	if !ok {
		return "", nil
	}
	next, err := base.Parse(target)
	if err != nil {
		return "", fmt.Errorf("%w: next page %q: %w", domain.ErrParse, target, withoutURL(err))
	}
	if next.Scheme != base.Scheme || next.Host != base.Host {
		return "", fmt.Errorf("%w: next page leaves %s://%s", domain.ErrParse, base.Scheme, base.Host)
	}
	return next.String(), nil
}

func nextLink(values []string) (string, bool) {
	for _, value := range values {
		for {
			start := strings.IndexByte(value, '<')
			end := strings.IndexByte(value, '>')
			if start < 0 || end < start {
				break
			}
			params, rest, _ := strings.Cut(value[end+1:], ",")
			if hasRelation(params, nextRelation) {
				return value[start+1 : end], true
			}
			value = rest
		}
	}
	return "", false
}

func hasRelation(params, relation string) bool {
	for param := range strings.SplitSeq(params, ";") {
		key, value, ok := strings.Cut(param, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), relationParam) {
			continue
		}
		for _, rel := range strings.Fields(strings.Trim(strings.TrimSpace(value), `"`)) {
			if strings.EqualFold(rel, relation) {
				return true
			}
		}
	}
	return false
}
