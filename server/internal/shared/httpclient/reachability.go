package httpclient

import "context"

func (c *Client) isUnreachable(host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unreachable[host]
}

func (c *Client) markUnreachable(ctx context.Context, host string, cause error) {
	c.mu.Lock()
	known := c.unreachable[host]
	c.unreachable[host] = true
	c.mu.Unlock()
	if !known {
		c.cfg.Logger.WarnContext(ctx, "host unreachable: what needs it stays unknown until it answers again", "host", host, "error", cause)
	}
}

func (c *Client) markReachable(ctx context.Context, host string) {
	c.mu.Lock()
	known := c.unreachable[host]
	delete(c.unreachable, host)
	c.mu.Unlock()
	if known {
		c.cfg.Logger.InfoContext(ctx, "host reachable again", "host", host)
	}
}
