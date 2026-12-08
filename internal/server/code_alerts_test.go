package server

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/ntfy"
	"github.com/uppertoe/vps-scaffold-auth/internal/ratelimit"
)

// captureOps sends srv's operator alerts to a test topic, and returns what
// the topic receives.
func captureOps(t *testing.T, srv *Server) *alertCapture {
	t.Helper()
	var cap alertCapture
	srv.ops = ntfy.New(cap.server(t).URL, "tk_ops")
	return &cap
}

// noticesAfter waits briefly for the security notices sent so far.
func noticesAfter(s *captureSender, want int) []email.Message {
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		s.mu.Lock()
		n := len(s.notices)
		s.mu.Unlock()
		if n >= want && want > 0 {
			break
		}
	}
	time.Sleep(50 * time.Millisecond) // let any extra notice arrive
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]email.Message(nil), s.notices...)
}

// alertsAfter waits briefly for the alerts sent so far.
func alertsAfter(cap *alertCapture, want int) []capturedAlert {
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline) && want > 0 && len(cap.all()) < want; time.Sleep(10 * time.Millisecond) {
	}
	time.Sleep(50 * time.Millisecond) // let any extra alert arrive
	return cap.all()
}

func dailyServer(t *testing.T, daily int) (*Server, *captureSender) {
	return testServerWith(t, func(c *config.Config) {
		c.RateLimitPerEmailCeiling = config.RateLimit{Count: 100, Window: time.Hour}
		c.RateLimitPerEmailDaily = config.RateLimit{Count: daily, Window: 24 * time.Hour}
		c.OTPResendCooldown = 0
	})
}

// The daily ceiling bounds a flood that stays under the hourly one, and the
// owner's usual network still gets a code.
func TestDailyCeilingBoundsASlowFlood(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := dailyServer(t, 3)
	loginAs(t, newClient(t, srv.Handler()), sender, "owner@example.com", nil) // from 10.0.0.1, spends one
	sentCount(sender)
	for i := 1; i <= 5; i++ {
		requestFrom(newClient(t, srv.Handler()), fmt.Sprintf("198.51.100.%d", i), "owner@example.com")
	}
	if n := sentCount(sender); n != 2 {
		t.Fatalf("slow flood sent %d codes, want 2 (3 a day, one spent signing in)", n)
	}
	newClient(t, srv.Handler()).postForm("/request", url.Values{"email": {"owner@example.com"}})
	if n := sentCount(sender); n != 1 {
		t.Errorf("owner's usual network got %d codes past the daily ceiling, want 1", n)
	}
}

// Reaching the daily ceiling alerts the operators on ntfy, once a day for the
// address however often it is reached, and sends no email.
func TestDailyCeilingAlertsOperatorsOnce(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := dailyServer(t, 1)
	cap := captureOps(t, srv)
	for i := 1; i <= 6; i++ {
		requestFrom(newClient(t, srv.Handler()), fmt.Sprintf("198.51.100.%d", i), "victim@example.com")
	}
	got := alertsAfter(cap, 1)
	if len(got) != 1 {
		t.Fatalf("alerts = %d, want one: %+v", len(got), got)
	}
	if got[0].title != "Sign-in codes for victim@example.com have reached the daily limit" {
		t.Errorf("title = %q", got[0].title)
	}
	if got[0].auth != "Bearer tk_ops" {
		t.Errorf("Authorization = %q", got[0].auth)
	}
	if !strings.Contains(got[0].body, "/admin/access?email=victim%40example.com") {
		t.Errorf("alert has no link to the person's access log:\n%s", got[0].body)
	}
	if n := len(noticesAfter(sender, 0)); n != 0 {
		t.Errorf("%d notice emails were sent about the alert, want none", n)
	}

	// The next day the address is reported again.
	srv.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	srv.alertAboutCodes("victim@example.com", codeAlertDaily, srv.now())
	if got := alertsAfter(cap, 2); len(got) != 2 {
		t.Errorf("alerts after a day = %d, want 2", len(got))
	}
}

// An address the policy does not permit gets only decoy codes, so naming it
// must not put it in front of the administrators.
func TestNoCodeAlertForAnAddressNotPermitted(t *testing.T) {
	srv, _ := dailyServer(t, 1)
	cap := captureOps(t, srv)
	for i := 1; i <= 4; i++ {
		requestFrom(newClient(t, srv.Handler()), fmt.Sprintf("198.51.100.%d", i), "stranger@other.org")
	}
	if got := alertsAfter(cap, 0); len(got) != 0 {
		t.Errorf("alerts for an address not permitted = %+v, want none", got)
	}
}

// Many addresses at once cannot flood the administrators.
func TestCodeAlertsAreCappedPerDay(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _ := dailyServer(t, 1)
	cap := captureOps(t, srv)
	for a := 0; a < maxCodeAlertsPerDay+3; a++ {
		addr := fmt.Sprintf("person%d@example.com", a)
		for i := 1; i <= 2; i++ {
			requestFrom(newClient(t, srv.Handler()), fmt.Sprintf("198.51.%d.%d", a, i), addr)
		}
	}
	got := alertsAfter(cap, maxCodeAlertsPerDay+1)
	if len(got) != maxCodeAlertsPerDay+1 {
		t.Fatalf("alerts = %d, want the cap of %d and one saying alerts have stopped", len(got), maxCodeAlertsPerDay)
	}
	stopped := 0
	for _, m := range got {
		if m.title == "Sign-in codes for many addresses have reached their limits" {
			stopped++
		}
	}
	if stopped != 1 {
		t.Errorf("alerts-have-stopped notices = %d, want 1", stopped)
	}
}

// A code destroyed by wrong guesses from several networks tells the
// administrators; wrong guesses short of the total do not.
func TestBurnedCodeAlertsAdministrators(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _ := testServerWith(t, func(c *config.Config) {
		c.OTPMaxAttempts = 2
		c.OTPMaxTotalAttempts = 3
	})
	cap := captureOps(t, srv)
	c := newClient(t, srv.Handler())
	c.postForm("/request", url.Values{"email": {"user@example.com"}})
	guess := func(ip string) {
		c.postWith("/verify-code", url.Values{"code": {"000000"}}, map[string]string{"X-Forwarded-For": ip})
	}
	guess("198.51.100.1")
	guess("198.51.100.2")
	if got := alertsAfter(cap, 0); len(got) != 0 {
		t.Fatalf("alert before the code was destroyed: %+v", got)
	}
	guess("198.51.100.3") // the third, and the code's total
	got := alertsAfter(cap, 1)
	if len(got) != 1 || got[0].title != "A sign-in code for user@example.com has been destroyed" {
		t.Fatalf("alerts = %+v, want one destroyed-code alert", got)
	}
	if !strings.Contains(got[0].body, "received 3 wrong guesses") {
		t.Errorf("alert does not give the number of guesses:\n%s", got[0].body)
	}
}

// A daily limiter that is full refuses a new address without that address
// having reached its own limit, so the administrators are not told it has.
func TestNoDailyAlertWhenTheLimiterIsFull(t *testing.T) {
	srv, sender := dailyServer(t, 1)
	cap := captureOps(t, srv)
	srv.emailDaily = ratelimit.New(1, 24*time.Hour, ratelimit.WithMaxKeys(1))
	srv.emailDaily.Allow("filler@example.org") // the one bucket, spent
	requestFrom(newClient(t, srv.Handler()), "198.51.100.1", "victim@example.com")
	if got := alertsAfter(cap, 0); len(got) != 0 {
		t.Errorf("alerts with the daily limiter full = %+v, want none", got)
	}
	if n := sentCount(sender); n != 0 {
		t.Errorf("sent %d codes with the daily limiter full, want none", n)
	}
}
