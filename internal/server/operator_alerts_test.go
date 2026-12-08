package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/ntfy"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// A card's use is alerted to the operators on ntfy, with the card, the
// outcome in words, the device's short form, the address and the local time,
// and is emailed to nobody.
func TestCardUseAlertsOperatorsOnNtfy(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, sender := testServer(t)
	cap := captureOps(t, srv)
	token := mintCode(t, srv, "Lab 1", "g")
	c := newClient(t, srv.Handler())
	c.get("/break/"+token, nil)
	if rec := c.postForm("/break", url.Values{"token": {token}}); rec.Code != http.StatusFound {
		t.Fatalf("POST = %d, want a grant", rec.Code)
	}
	got := alertsAfter(cap, 1)
	if len(got) != 1 || got[0].title != "The break-glass card for Lab 1 was used" || got[0].auth != "Bearer tk_ops" {
		t.Fatalf("alerts = %+v, want one about Lab 1", got)
	}
	for _, want := range []string{"The break-glass card for Lab 1 was scanned on ", "Card: Lab 1\n", "Outcome: Access granted\n", "Device: ", "Address: "} {
		if !strings.Contains(got[0].body, want) {
			t.Errorf("alert lacks %q:\n%s", want, got[0].body)
		}
	}
	if n := len(noticesAfter(sender, 0)); n != 0 {
		t.Errorf("%d notice emails were sent about a card's use, want none", n)
	}
}

// The alert's wording: the device is its short form, never the raw
// User-Agent, and a refused outcome reads as a refusal.
func TestCardUseAlertWording(t *testing.T) {
	srv, _ := testServer(t)
	at := time.Date(2026, 12, 7, 15, 4, 0, 0, srv.loc)
	title, text := srv.cardUseAlert(breakglass.UseEvent{Label: "Theatre 4", Outcome: store.OutcomeGranted, ClientIP: "10.20.30.40", UserAgent: iphoneUA, Time: at.UTC()})
	want := "The break-glass card for Theatre 4 was scanned on 7 December 2026 at 3:04 pm.\n\n" +
		"Card: Theatre 4\nOutcome: Access granted\nDevice: Safari on iPhone\nAddress: 10.20.30.40\nTime: 7 December 2026 at 3:04 pm\n"
	if title != "The break-glass card for Theatre 4 was used" || text != want {
		t.Fatalf("title %q\ntext %q\nwant %q", title, text, want)
	}
	_, text = srv.cardUseAlert(breakglass.UseEvent{Label: "Lab", Outcome: store.OutcomeRevoked, ClientIP: "10.0.0.1", Time: at})
	if !strings.Contains(text, "Outcome: Access refused\nDevice: Unknown device\n") {
		t.Fatalf("text = %q", text)
	}
}

// The site-wide pause is alerted once a day to the operators, and no email
// goes to an administrator.
func TestSitePausedAlertIsOnNtfy(t *testing.T) {
	srv, sender := testServer(t)
	cap := captureOps(t, srv)
	now := time.Date(2026, 12, 7, 15, 4, 0, 0, srv.loc)
	srv.alertSitePaused(now)
	srv.alertSitePaused(now.Add(time.Hour)) // the same day: once only
	got := alertsAfter(cap, 1)
	if len(got) != 1 || got[0].title != "Sign-in codes are paused for new devices today" || !strings.Contains(got[0].body, "/admin/access") {
		t.Fatalf("alerts = %+v", got)
	}
	if n := len(noticesAfter(sender, 0)); n != 0 {
		t.Errorf("%d notice emails, want none", n)
	}
}

// With no ntfy topic (only possible under the dev flag, since the standard
// build refuses to start without one), every kind of alert is logged at error
// level, so it is never dropped silently.
func TestAlertsWithoutATopicAreLogged(t *testing.T) {
	logs := logsTo(t)
	srv, _ := testServerWith(t, func(c *config.Config) { c.NtfyURL = "" })
	now := srv.now()
	srv.alertSitePaused(now)
	srv.postFeedAlert("Gateway group feed needs attention", "body")
	srv.ops.Alert(srv.cardUseAlert(breakglass.UseEvent{Label: "Lab 1", Time: now}))
	got := logs.String()
	for _, want := range []string{"operator alert not sent: NTFY_URL is not set", "Sign-in codes are paused", "Gateway group feed needs attention", "The break-glass card for Lab 1 was used"} {
		if !strings.Contains(got, want) {
			t.Errorf("log lacks %q:\n%s", want, got)
		}
	}
}

// A topic that is down is retried, and when it stays down the alert is
// logged as not sent.
func TestAlertFailureIsLogged(t *testing.T) {
	logs := logsTo(t)
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer ts.Close()
	srv, _ := testServer(t)
	srv.ops = ntfy.New(ts.URL, "")
	srv.ops.SetTransport(http.DefaultTransport, time.Millisecond)
	srv.postFeedAlert("Gateway group feed needs attention", "body")
	waitFor(t, func() bool { return strings.Contains(logs.String(), "operator alert not sent") })
	if hits.Load() < 2 {
		t.Errorf("the topic was tried %d times, want a retry", hits.Load())
	}
	if !strings.Contains(logs.String(), "Gateway group feed needs attention") {
		t.Errorf("log does not name the alert: %s", logs.String())
	}
}
