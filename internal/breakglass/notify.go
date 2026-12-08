package breakglass

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/logsafe"
	"github.com/uppertoe/vps-scaffold-auth/internal/safego"
)

// UseEvent describes a single break-glass use for notification purposes.
type UseEvent struct {
	Label     string    `json:"label"`
	Outcome   string    `json:"outcome"`
	ClientIP  string    `json:"client_ip"`
	UserAgent string    `json:"user_agent"`
	Time      time.Time `json:"time"`
}

// Notifier delivers break-glass use-notifications to the webhook an
// administrator has set, if any. The operators' alert about a use is sent
// separately, to the server's ntfy topic (the server package). Delivery is best-effort and must never block the
// scan request, so call Notify, which fans out on its own goroutine.
type Notifier struct {
	webhookURL     string
	webhookTimeout time.Duration
	httpClient     *http.Client
	// blocked decides which resolved webhook addresses may not be dialled.
	blocked func(net.IP) bool
}

// NewNotifier builds a Notifier. webhookURL may be empty (no webhook).
func NewNotifier(webhookURL string, webhookTimeout time.Duration) *Notifier {
	if webhookTimeout <= 0 {
		webhookTimeout = 5 * time.Second
	}
	n := &Notifier{
		webhookURL:     webhookURL,
		webhookTimeout: webhookTimeout,
		blocked:        blockedWebhookIP,
	}
	// One notifier is built per event, so its transport is one-shot: keep-
	// alives are off and the connection is closed once the delivery is done,
	// otherwise every completed delivery would leave an idle connection (and
	// its goroutines) behind until the receiver dropped it.
	n.httpClient = &http.Client{
		Timeout: webhookTimeout,
		Transport: &http.Transport{
			DialContext:         n.dialGuarded,
			TLSHandshakeTimeout: webhookTimeout,
			DisableKeepAlives:   true,
			MaxIdleConns:        1,
			IdleConnTimeout:     time.Second,
		},
		// A redirect could point an otherwise acceptable destination at a
		// blocked one. The 3xx is returned as the response and logged instead.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return n
}

// blockedWebhookIP reports whether a resolved webhook address must not be
// connected to: loopback, link-local (cloud metadata), unspecified and
// multicast. Private ranges are intentionally allowed, since notifications
// legitimately target internal services on this stack. The admin settings
// form checks a literal address the same way; this check runs on what the
// hostname actually resolves to, at connection time, so a name that points
// at a blocked address is refused as well.
func blockedWebhookIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast()
}

// dialGuarded resolves the host, drops blocked addresses, and dials the first
// acceptable one. Dialling the resolved address directly means the check and
// the connection see the same answer.
func (n *Notifier) dialGuarded(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: n.webhookTimeout}
	var lastErr error
	for _, ip := range ips {
		if n.blocked(ip.IP) {
			lastErr = fmt.Errorf("webhook host %s resolves to a blocked address %s", host, ip.IP)
			continue
		}
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("webhook host %s has no address", host)
	}
	return nil, lastErr
}

// Notify delivers ev asynchronously. It returns immediately; failures are
// logged, not surfaced, so an emergency grant is never delayed or blocked by a
// slow webhook.
func (n *Notifier) Notify(ev UseEvent) {
	if n == nil {
		return
	}
	// The context is detached from the request, which has already been
	// answered.
	safego.Go("break-glass webhook", func() {
		ctx, cancel := context.WithTimeout(context.Background(), n.webhookTimeout+2*time.Second)
		defer cancel()
		n.sendWebhook(ctx, ev)
	})
}

func (n *Notifier) sendWebhook(ctx context.Context, ev UseEvent) {
	if n.webhookURL == "" {
		return
	}
	body, err := json.Marshal(ev)
	if err != nil {
		slog.Error("breakglass notify: marshal", "err", logsafe.Err(err))
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.webhookURL, bytes.NewReader(body))
	if err != nil {
		// A URL that does not parse may carry a token: it is not logged.
		slog.Error("breakglass notify: build webhook request", "err", logsafe.Err(withoutURL(err)))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Close = true
	defer n.httpClient.CloseIdleConnections()
	resp, err := n.httpClient.Do(req)
	if err != nil {
		slog.Error("breakglass notify: webhook POST", "err", logsafe.Err(withoutURL(err)))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		slog.Error("breakglass notify: webhook returned an error", "status", logsafe.Value(resp.Status))
	}
}

// withoutURL drops the address from an error the HTTP client wrapped in a
// *url.Error, keeping the cause, since the webhook's address may carry a
// token. Any other error is returned as it is.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}
