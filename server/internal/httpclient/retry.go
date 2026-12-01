package httpclient

import (
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"
)

func (c *Client) shouldRetry(attempt int, result outcome) bool {
	return result.retryable && attempt < c.cfg.MaxAttempts && result.retryAfter <= c.cfg.MaxDelay
}

func (c *Client) delay(attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		return retryAfter
	}
	return c.backoff(attempt)
}

// backoff doubles BaseDelay with every attempt up to MaxDelay and picks a random delay from the upper half,
// so clients that failed together do not retry together.
func (c *Client) backoff(attempt int) time.Duration {
	ceiling := c.cfg.BaseDelay
	for range attempt - 1 {
		if ceiling >= c.cfg.MaxDelay {
			break
		}
		ceiling *= 2
	}
	ceiling = min(ceiling, c.cfg.MaxDelay)
	half := ceiling / 2
	return half + rand.N(ceiling-half+1)
}

func parseRetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(at.Sub(now), 0)
	}
	return 0
}
