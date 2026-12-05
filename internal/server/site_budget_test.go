// Tests of the site's daily budget of wrong codes (OTP_MAX_DAILY_WRONG_SITE).

package server

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// The hospital network in these tests. The test client's own address,
// 10.0.0.1, is outside it.
const hospitalIP = "192.0.2.10"

// siteServer is a server whose site budget is four wrong codes a day, with
// passkeys on, the hospital network set, and a clock the test moves.
func siteServer(t *testing.T) (*Server, *captureSender, func(time.Duration)) {
	t.Helper()
	ranges, err := config.ParseNetworkRanges("hosp=192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	srv, sender := pkServer(t, func(c *config.Config) {
		c.OTPMaxDailyWrongSite = 4
		c.OTPResendCooldown = time.Second
		c.NetworkRanges = ranges
		c.NetworkNames = config.NetworkNamesAsWritten("hosp=192.0.2.0/24")
		c.RateLimitPerEmailCeiling = config.RateLimit{Count: 100, Window: time.Hour}
	})
	clock := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return clock }
	return srv, sender, func(d time.Duration) {
		clock = clock.Add(d)
		srv.now = func() time.Time { return clock }
	}
}

// spendSiteBudget makes four wrong codes, at two addresses from networks
// nobody has signed in from.
func spendSiteBudget(t *testing.T, srv *Server, tick func(time.Duration)) {
	t.Helper()
	for i := 1; i <= 4; i++ {
		tick(2 * time.Second)
		ip := fmt.Sprintf("203.0.113.%d", i)
		c := newClient(t, srv.Handler())
		c.postWith("/request", url.Values{"email": {fmt.Sprintf("target%d@example.com", i%2)}}, fromIP(ip))
		c.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP(ip))
	}
}

// pausedAlerts are the alerts sent so far that codes are paused.
func pausedAlerts(sender *captureSender) []email.Message {
	var out []email.Message
	for _, m := range noticesAfter(sender, 0) {
		if m.Subject == "Sign-in codes are paused for new devices today" {
			out = append(out, m)
		}
	}
	return out
}

// codeFrom asks for a code for addr from ip and returns it ("" if none was
// sent), leaving c on the code page.
func codeFrom(t *testing.T, c *client, sender *captureSender, addr, ip string) string {
	t.Helper()
	sender.reset()
	c.postWith("/request", url.Values{"email": {addr}}, fromIP(ip))
	if sentCount(sender) == 0 {
		return ""
	}
	sender.mu.Lock()
	defer sender.mu.Unlock()
	return reDigits.FindString(sender.last.Text)
}

// Under the budget, a code works from any network.
func TestSiteBudgetUnderBudgetCodesWorkEverywhere(t *testing.T) {
	srv, sender, tick := siteServer(t)
	for _, ip := range []string{"198.51.100.7", hospitalIP} {
		tick(2 * time.Second)
		c := newClient(t, srv.Handler())
		code := codeFrom(t, c, sender, "user@example.com", ip)
		if code == "" {
			t.Fatalf("no code from %s under the budget", ip)
		}
		if rec := c.postWith("/verify-code", url.Values{"code": {code}}, fromIP(ip)); rec.Code != http.StatusFound {
			t.Errorf("a code from %s under the budget = %d, want 302", ip, rec.Code)
		}
	}
}

// Once the budget is spent, a new device off the hospital network is sent no
// code, and its right code is refused without a comparison, with the
// owner's message. The hospital network, a device that has signed in with
// the address before, and a passkey all still sign in. The administrators
// are told once, and a new Server on the same database is still paused.
func TestSiteBudgetPausesNewDevicesOnly(t *testing.T) {
	srv, sender, tick := siteServer(t)
	// Before the pause: a passkey for one person, a sign-in from a device
	// for another, and a live code on a new device for a third.
	a, _ := addPasskeyFromPage(t, srv, sender, "pk@example.com")
	known := newClient(t, srv.Handler())
	tick(2 * time.Second)
	code := codeFrom(t, known, sender, "known@example.com", "198.51.100.20")
	if rec := known.postWith("/verify-code", url.Values{"code": {code}}, fromIP("198.51.100.20")); rec.Code != http.StatusFound {
		t.Fatalf("known device's first sign-in = %d", rec.Code)
	}
	fresh := newClient(t, srv.Handler())
	tick(2 * time.Second)
	live := codeFrom(t, fresh, sender, "new@example.com", "198.51.100.30")
	if live == "" {
		t.Fatal("no code before the pause")
	}
	spendSiteBudget(t, srv, tick)
	got := pausedAlerts(sender)
	if len(got) != 1 || got[0].To != "admin@example.com" || !strings.Contains(got[0].Text, "reached the daily limit of 4") {
		t.Fatalf("alerts = %+v, want one that codes are paused", got)
	}

	// A new device off the network: the right code is not compared.
	rec := fresh.postWith("/verify-code", url.Values{"code": {live}}, fromIP("198.51.100.30"))
	body := html.UnescapeString(rec.Body.String())
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(body, msgSitePaused) || !strings.Contains(body, `name="code"`) {
		t.Fatalf("a new device while paused = %d:\n%s", rec.Code, body)
	}
	if fresh.cookies[session.SessionCookie] != nil {
		t.Fatal("a code was accepted from a new device while paused")
	}
	tick(2 * time.Second)
	if c := codeFrom(t, newClient(t, srv.Handler()), sender, "new@example.com", "198.51.100.31"); c != "" {
		t.Error("a code was sent to a new device while paused")
	}
	tick(2 * time.Second)
	sender.reset()
	fresh.postWith("/resend-code", url.Values{}, fromIP("198.51.100.30"))
	if n := sentCount(sender); n != 0 {
		t.Error("Send a new code sent a code to a new device while paused")
	}

	// The hospital network.
	tick(2 * time.Second)
	hosp := newClient(t, srv.Handler())
	code = codeFrom(t, hosp, sender, "new@example.com", hospitalIP)
	if rec := hosp.postWith("/verify-code", url.Values{"code": {code}}, fromIP(hospitalIP)); code == "" || rec.Code != http.StatusFound {
		t.Errorf("the hospital network while paused: code %q, %d", code, rec.Code)
	}
	// The device that signed in with the address before.
	tick(2 * time.Second)
	again := newClient(t, srv.Handler())
	code = codeFrom(t, again, sender, "known@example.com", "198.51.100.20")
	if rec := again.postWith("/verify-code", url.Values{"code": {code}}, fromIP("198.51.100.20")); code == "" || rec.Code != http.StatusFound {
		t.Errorf("a known device while paused: code %q, %d", code, rec.Code)
	}
	// A passkey.
	if c, rec := passkeySignIn(t, srv, a, ""); rec.Code >= 400 || c.cookies[session.SessionCookie] == nil {
		t.Errorf("a passkey while paused = %d", rec.Code)
	}
	// More wrong codes, which are still counted, do not alert again.
	hosp2 := newClient(t, srv.Handler())
	tick(2 * time.Second)
	codeFrom(t, hosp2, sender, "x@example.com", hospitalIP)
	hosp2.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP(hospitalIP))
	if got := pausedAlerts(sender); len(got) != 1 {
		t.Errorf("alerts after more wrong codes = %d, want still 1", len(got))
	}

	// A restart: a new Server on the same database is still paused.
	again2, err := New(srv.cfg, srv.store, sender)
	if err != nil {
		t.Fatal(err)
	}
	again2.now = srv.now
	c := newClient(t, again2.Handler())
	c.postWith("/request", url.Values{"email": {"new@example.com"}}, fromIP("198.51.100.40"))
	rec = c.postWith("/verify-code", url.Values{"code": {"000000"}}, fromIP("198.51.100.40"))
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(html.UnescapeString(rec.Body.String()), msgSitePaused) {
		t.Errorf("after a restart = %d, want still paused", rec.Code)
	}
	// The next day codes work again.
	tick(24 * time.Hour)
	c = newClient(t, srv.Handler())
	code = codeFrom(t, c, sender, "new@example.com", "198.51.100.41")
	if rec := c.postWith("/verify-code", url.Values{"code": {code}}, fromIP("198.51.100.41")); code == "" || rec.Code != http.StatusFound {
		t.Errorf("the next day: code %q, %d", code, rec.Code)
	}
}

// An address at its own cap is told so, even while the site is paused.
func TestSiteBudgetAddressCapComesFirst(t *testing.T) {
	srv, _, tick := siteServer(t)
	srv.cfg.OTPMaxDailyWrong = 2
	for i := 0; i < 2; i++ {
		tick(2 * time.Second)
		c := newClient(t, srv.Handler())
		c.postWith("/request", url.Values{"email": {"user@example.com"}}, fromIP("203.0.113.9"))
		c.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP("203.0.113.9"))
	}
	spendSiteBudget(t, srv, tick)
	c := newClient(t, srv.Handler())
	c.postWith("/request", url.Values{"email": {"user@example.com"}}, fromIP("203.0.113.9"))
	body := html.UnescapeString(c.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP("203.0.113.9")).Body.String())
	if !strings.Contains(body, msgDailyWrongCodes) || strings.Contains(body, msgSitePaused) {
		t.Errorf("an address at its cap while paused:\n%s", body)
	}
}

// While paused, an address that may sign in and one that may not are
// answered alike, page for page; a decoy address simply has no known device.
func TestSiteBudgetMatchesForDecoy(t *testing.T) {
	srv, _, tick := siteServer(t)
	spendSiteBudget(t, srv, tick)
	trace := func(addr string) []string {
		var out []string
		note := func(step string, rec *httptest.ResponseRecorder) {
			var set []string
			for _, ck := range rec.Result().Cookies() {
				set = append(set, fmt.Sprintf("%s(%d)", ck.Name, ck.MaxAge))
			}
			out = append(out, fmt.Sprintf("%s: %d %v\n%s", step, rec.Code, set, strings.ReplaceAll(rec.Body.String(), addr, "ADDR")))
		}
		c := newClient(t, srv.Handler())
		tick(2 * time.Second)
		note("request", c.postWith("/request", url.Values{"email": {addr}}, fromIP("198.51.100.60")))
		note("guess", c.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP("198.51.100.60")))
		tick(2 * time.Second)
		note("resend", c.postWith("/resend-code", url.Values{}, fromIP("198.51.100.60")))
		note("guess", c.postWith("/verify-code", url.Values{"code": {"000000"}}, fromIP("198.51.100.60")))
		return out
	}
	real, decoy := trace("user@example.com"), trace("nobody@outsider.com")
	sawPause := false
	for i := range real {
		if real[i] != decoy[i] {
			t.Errorf("step %d differs:\nreal:  %.400s\ndecoy: %.400s", i, real[i], decoy[i])
		}
		sawPause = sawPause || strings.Contains(html.UnescapeString(real[i]), msgSitePaused)
	}
	if !sawPause {
		t.Error("neither trace was paused")
	}
}

// An invitation's code step follows the same rule.
func TestSiteBudgetOnAnInvitation(t *testing.T) {
	srv, sender, ml, c := inviteAdmin(t)
	srv.cfg.OTPMaxDailyWrongSite = 2
	invite(t, c, adminInviteForm("k.lee@monash.org"))
	token := strings.TrimPrefix(inviteLinkIn(t, ml.waitFor(1, invitationsTo("k.lee@monash.org"))[0]), "/invite/")
	p := newClient(t, srv.Handler())
	sender.reset()
	p.postWith("/invite/send", url.Values{"token": {token}}, fromIP("198.51.100.70"))
	code := sender.code()
	for i := 0; i < 2; i++ {
		p.postWith("/verify-code", url.Values{"code": {"nope"}, "token": {token}}, fromIP("198.51.100.70"))
	}
	rec := p.postWith("/verify-code", url.Values{"code": {code}, "token": {token}}, fromIP("198.51.100.70"))
	body := html.UnescapeString(rec.Body.String())
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(body, msgSitePaused) || !strings.Contains(body, "<b>Fellowship enquiries</b>") {
		t.Fatalf("the right code while paused = %d:\n%s", rec.Code, body)
	}
	if p.cookies[session.SessionCookie] != nil {
		t.Fatal("the invitation was accepted while paused")
	}
}
