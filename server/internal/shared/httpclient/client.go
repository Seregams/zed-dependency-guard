package httpclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/clock"
)

func DefaultConfig(userAgent string, logger *slog.Logger) Config {
	return Config{
		UserAgent:      userAgent,
		Logger:         logger,
		Clock:          clock.System{},
		AttemptTimeout: defaultAttemptTimeout,
		MaxAttempts:    defaultMaxAttempts,
		BaseDelay:      defaultBaseDelay,
		MaxDelay:       defaultMaxDelay,
		MaxBodyBytes:   defaultMaxBodyBytes,
	}
}

func New(cfg Config) *Client {
	return &Client{cfg: cfg, http: &http.Client{}, unreachable: map[string]bool{}}
}

func (c *Client) Get(ctx context.Context, req Request) ([]byte, error) {
	result, err := c.send(ctx, http.MethodGet, req, nil)
	return result.body, err
}

func (c *Client) GetPage(ctx context.Context, req Request) (Page, error) {
	result, err := c.send(ctx, http.MethodGet, req, nil)
	if err != nil {
		return Page{}, err
	}
	base, err := url.Parse(req.URL)
	if err != nil {
		return Page{}, fmt.Errorf("parse %s: %w", req.URL, withoutURL(err))
	}
	next, err := nextPage(base, result.header.Values(linkHeader))
	if err != nil {
		return Page{}, fmt.Errorf("next page of GET %s: %w", base.Redacted(), err)
	}
	return Page{Body: result.body, Next: next}, nil
}

func (c *Client) Post(ctx context.Context, req Request, body []byte) ([]byte, error) {
	result, err := c.send(ctx, http.MethodPost, req, body)
	return result.body, err
}

func (c *Client) send(ctx context.Context, method string, req Request, body []byte) (outcome, error) {
	base, err := c.newRequest(ctx, method, req, body)
	if err != nil {
		return outcome{}, err
	}
	target, host := base.URL.Redacted(), base.URL.Host

	for attempt := 1; ; attempt++ {
		result := c.attempt(ctx, base)
		if !result.unreachable {
			c.markReachable(ctx, host)
		}
		switch {
		case result.err == nil:
			return result, nil
		case ctx.Err() != nil:
			return outcome{}, fmt.Errorf("%s %s: %w", method, target, ctx.Err())
		case !c.shouldRetry(attempt, result) || result.unreachable && c.isUnreachable(host):
			if result.unreachable {
				c.markUnreachable(ctx, host, result.err)
			}
			return outcome{}, fmt.Errorf("%s %s, attempt %d: %w", method, target, attempt, result.err)
		}

		delay := c.delay(attempt, result.retryAfter)
		c.cfg.Logger.DebugContext(ctx, "retrying HTTP request",
			"method", method, "url", target, "attempt", attempt, "delay", delay, "reason", result.err)
		if err := c.cfg.Clock.Sleep(ctx, delay); err != nil {
			return outcome{}, fmt.Errorf("%s %s: %w", method, target, err)
		}
	}
}

func (c *Client) newRequest(ctx context.Context, method string, req Request, body []byte) (*http.Request, error) {
	base, err := http.NewRequestWithContext(ctx, method, req.URL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build %s request: %w", method, withoutURL(err))
	}
	maps.Copy(base.Header, req.Header)
	base.Header.Set(userAgentHeader, c.cfg.UserAgent)
	return base, nil
}

func (c *Client) attempt(ctx context.Context, base *http.Request) outcome {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.AttemptTimeout)
	defer cancel()

	req := base.WithContext(ctx)
	body, err := base.GetBody()
	if err != nil {
		return outcome{err: fmt.Errorf("%w: rewind request body: %w", domain.ErrNetwork, err)}
	}
	req.Body = body

	resp, err := c.http.Do(req)
	if err != nil {
		return transportFailure(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		drain(resp.Body)
		return c.statusFailure(resp)
	}
	result := c.readBody(resp.Body)
	result.header = resp.Header
	return result
}

func (c *Client) readBody(body io.Reader) outcome {
	data, err := io.ReadAll(io.LimitReader(body, c.cfg.MaxBodyBytes+1))
	if err != nil {
		return transportFailure(err)
	}
	if int64(len(data)) > c.cfg.MaxBodyBytes {
		return outcome{err: fmt.Errorf("%w: response body exceeds %d bytes", domain.ErrNetwork, c.cfg.MaxBodyBytes)}
	}
	return outcome{body: data}
}

func drain(body io.Reader) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, drainLimitBytes))
}

func withoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}
