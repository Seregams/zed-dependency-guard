package httpclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
)

func transportFailure(err error) outcome {
	class := domain.ErrNetwork
	if isTimeout(err) {
		class = domain.ErrTimeout
	}
	return outcome{err: fmt.Errorf("%w: %w", class, withoutURL(err)), retryable: true, unreachable: true}
}

func (c *Client) statusFailure(resp *http.Response) outcome {
	retryAfter := parseRetryAfter(resp.Header.Get(retryAfterHeader), c.cfg.Clock.Now())
	status := "status " + resp.Status
	if retryAfter > 0 {
		status += ", retry after " + retryAfter.String()
	}
	return outcome{
		err:        fmt.Errorf("%s: %w", status, statusClass(resp)),
		retryable:  resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError,
		retryAfter: retryAfter,
	}
}

// statusClass treats a 403 that says the rate limit is used up, as GitHub's does, as a rate limit.
func statusClass(resp *http.Response) error {
	exhausted := resp.Header.Get(rateLimitRemainingHeader) == rateLimitExhausted || resp.Header.Get(retryAfterHeader) != ""
	switch code := resp.StatusCode; {
	case code == http.StatusForbidden && exhausted:
		return domain.ErrRateLimited
	case code == http.StatusUnauthorized, code == http.StatusForbidden:
		return domain.ErrUnauthorized
	case code == http.StatusNotFound:
		return domain.ErrNotFound
	case code == http.StatusTooManyRequests:
		return domain.ErrRateLimited
	default:
		return domain.ErrNetwork
	}
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
}
