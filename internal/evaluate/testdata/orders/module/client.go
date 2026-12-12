// Package orders is a small service used to show how protected requirements
// exercise failures at a boundary: an HTTP client that retries, a ledger that
// applies messages once, a transfer inside a transaction, and a worker.
package orders

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Client reads an order's status, retrying what may succeed on a second try.
type Client struct {
	HTTP     *http.Client
	BaseURL  string
	Attempts int
	Backoff  time.Duration
}

// Status returns the status of one order. A transport failure and a server
// error are retried after Backoff, up to Attempts; any other answer is final.
// A cancelled context ends the wait between attempts.
func (c *Client) Status(ctx context.Context, id string) (string, error) {
	var last error
	for attempt := range c.Attempts {
		if attempt > 0 {
			if err := wait(ctx, c.Backoff); err != nil {
				return "", err
			}
		}
		status, retry, err := c.once(ctx, id)
		if err == nil {
			return status, nil
		}
		if !retry {
			return "", err
		}
		last = err
	}
	return "", fmt.Errorf("order %s: gave up after %d attempt(s): %w", id, c.Attempts, last)
}

func wait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) once(ctx context.Context, id string) (status string, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/orders/"+id, http.NoBody)
	if err != nil {
		return "", false, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", ctx.Err() == nil, err
	}
	body, readErr := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); closeErr != nil && readErr == nil {
		readErr = closeErr
	}
	switch {
	case resp.StatusCode >= http.StatusInternalServerError:
		return "", true, fmt.Errorf("order %s: server answered %s", id, resp.Status)
	case resp.StatusCode != http.StatusOK:
		return "", false, fmt.Errorf("order %s: %s", id, resp.Status)
	case readErr != nil:
		return "", true, readErr
	}
	return string(body), false, nil
}
