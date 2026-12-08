// Package ntfy sends the gateway's alerts to its operators. Every alert that
// is for an operator and not for a person using the gateway goes through one
// Client, to the server's standard ntfy topic (NTFY_URL, with NTFY_TOKEN as
// its bearer token when the topic needs one). Nothing here sends email.
package ntfy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/logsafe"
	"github.com/uppertoe/vps-scaffold-auth/internal/safego"
)

// Client posts alerts to one ntfy topic. The zero value has no topic, and
// then every alert is logged at error level and is never lost silently.
type Client struct {
	url   string
	token string
	http  *http.Client
	// attempts is how many times one alert is tried, and pause the wait
	// before each retry (doubled each time).
	attempts int
	pause    time.Duration
}

// New returns a Client for the topic at topicURL. token may be empty.
func New(topicURL, token string) *Client {
	return &Client{
		url: strings.TrimSpace(topicURL), token: strings.TrimSpace(token),
		http: &http.Client{
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		attempts: 3, pause: 2 * time.Second,
	}
}

// Configured reports whether the Client has a topic.
func (c *Client) Configured() bool { return c != nil && c.url != "" }

// SetTransport replaces the HTTP transport and the wait between retries, for
// tests.
func (c *Client) SetTransport(rt http.RoundTripper, pause time.Duration) {
	c.http.Transport = rt
	c.pause = pause
}

// Alert sends an alert in the background and returns at once, so an alert
// raised while a request is answered adds nothing to the response. A failure
// is retried, then logged at error level with the alert's title. Without a
// topic the alert is logged in the same way, so it is never dropped silently.
func (c *Client) Alert(title, msg string) {
	if !c.Configured() {
		slog.Error("operator alert not sent: NTFY_URL is not set", "title", title)
		return
	}
	safego.Go("operator alert", func() {
		if err := c.Send(context.Background(), title, msg); err != nil {
			slog.Error("operator alert not sent", "title", title, "err", logsafe.Err(withoutURL(err)))
		}
	})
}

// Send posts one alert and waits for it, retrying a failure.
func (c *Client) Send(ctx context.Context, title, msg string) error {
	if !c.Configured() {
		return errors.New("NTFY_URL is not set")
	}
	var err error
	wait := c.pause
	for i := 0; i < max(1, c.attempts); i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			wait *= 2
		}
		if err = c.post(ctx, title, msg); err == nil {
			return nil
		}
	}
	return err
}

func (c *Client) post(ctx context.Context, title, msg string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, strings.NewReader(msg))
	if err != nil {
		return err
	}
	req.Header.Set("Title", title)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("the topic refused the alert: HTTP %d", resp.StatusCode)
	}
	return nil
}

// withoutURL drops the topic's address from an error, since a topic's name
// is its secret.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}
