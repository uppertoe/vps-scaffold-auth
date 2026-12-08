// Tests of the daily cap on wrong codes for one address (OTP_MAX_DAILY_WRONG).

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
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// dailyWrongServer is a server whose daily cap is four wrong codes, with two
// a network at one code, and a clock the test moves.
func dailyWrongServer(t *testing.T) (*Server, *captureSender, func(time.Duration)) {
	t.Helper()
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.OTPMaxAttempts = 2
		c.OTPMaxTotalAttempts = 50
		c.OTPMaxDailyWrong = 4
		c.OTPResendCooldown = time.Second
		c.RateLimitPerEmailCeiling = config.RateLimit{Count: 100, Window: time.Hour}
	})
	clock := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return clock }
	return srv, sender, func(d time.Duration) {
		clock = clock.Add(d)
		srv.now = func() time.Time { return clock }
	}
}

func fromIP(ip string) map[string]string { return map[string]string{"X-Forwarded-For": ip} }

// A guesser who asks for a fresh code from a new network each time is
// stopped for the day by the address's cap: once it is reached, no code is
// sent, the right code is refused without being compared, and the page says
// why. The next day the address signs in again.
func TestDailyWrongCodeCapStopsFreshCodes(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender, tick := dailyWrongServer(t)
	const addr = "user@example.com"
	var live string
	for i := 1; i <= 2; i++ {
		tick(2 * time.Second)
		ip := fmt.Sprintf("198.51.100.%d", i)
		c := newClient(t, srv.Handler())
		sender.reset()
		c.postWith("/request", url.Values{"email": {addr}}, fromIP(ip))
		if live = sender.code(); live == "" {
			t.Fatalf("round %d: no code sent", i)
		}
		for j := 0; j < 2; j++ {
			c.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP(ip))
		}
	}
	// The owner, from a network not yet used, asks for a code: none is
	// sent, and "Send a new code" sends none either.
	tick(2 * time.Second)
	owner := newClient(t, srv.Handler())
	sender.reset()
	if rec := owner.postWith("/request", url.Values{"email": {addr}}, fromIP("203.0.113.7")); rec.Code != http.StatusOK {
		t.Fatalf("/request at the cap = %d, want the usual code page", rec.Code)
	}
	tick(2 * time.Second)
	owner.postWith("/resend-code", url.Values{}, fromIP("203.0.113.7"))
	if n := sentCount(sender); n != 0 {
		t.Fatalf("%d codes were sent to an address at its daily cap", n)
	}
	// The last code sent is still live, and right, but is not compared.
	rec := owner.postWith("/verify-code", url.Values{"code": {live}}, fromIP("203.0.113.7"))
	body := html.UnescapeString(rec.Body.String())
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(body, msgDailyWrongCodes) || !strings.Contains(body, `name="code"`) {
		t.Fatalf("the right code at the cap = %d:\n%s", rec.Code, body)
	}
	if owner.cookies[session.SessionCookie] != nil {
		t.Fatal("a code was accepted at the daily cap")
	}
	// The next day the address is sent a code, and it works.
	tick(24 * time.Hour)
	sender.reset()
	owner.postWith("/request", url.Values{"email": {addr}}, fromIP("203.0.113.7"))
	code := sender.code()
	if code == "" {
		t.Fatal("no code the next day")
	}
	if rec := owner.postWith("/verify-code", url.Values{"code": {code}}, fromIP("203.0.113.7")); rec.Code != http.StatusFound {
		t.Fatalf("the next day's code = %d, want 302", rec.Code)
	}
}

// codeTrace runs one address through the requests an attacker can make and
// records what each answered, with the address taken out of the page, so two
// addresses' traces can be compared.
func codeTrace(t *testing.T, srv *Server, tick func(time.Duration), addr string) []string {
	t.Helper()
	var out []string
	note := func(step string, rec *httptest.ResponseRecorder) {
		body := strings.ReplaceAll(rec.Body.String(), addr, "ADDR")
		var set []string
		for _, ck := range rec.Result().Cookies() {
			set = append(set, fmt.Sprintf("%s(%d)", ck.Name, ck.MaxAge))
		}
		out = append(out, fmt.Sprintf("%s: %d %v\n%s", step, rec.Code, set, body))
	}
	for i := 1; i <= 3; i++ {
		tick(2 * time.Second)
		ip := fmt.Sprintf("198.51.100.%d", i)
		c := newClient(t, srv.Handler())
		note("request", c.postWith("/request", url.Values{"email": {addr}}, fromIP(ip)))
		for j := 0; j < 2; j++ {
			note("guess", c.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP(ip)))
		}
		tick(2 * time.Second)
		note("resend", c.postWith("/resend-code", url.Values{}, fromIP(ip)))
		note("guess after resend", c.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP(ip)))
	}
	return out
}

// The cap is reached, and answered, the same way for an address that may
// sign in and one that may not (a decoy): every page, status and cookie
// along the way matches.
func TestDailyWrongCodeCapMatchesForDecoy(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender, tick := dailyWrongServer(t)
	real := codeTrace(t, srv, tick, "user@example.com")
	decoy := codeTrace(t, srv, tick, "nobody@outsider.com")
	sentCount(sender)
	if len(real) != len(decoy) {
		t.Fatalf("traces differ in length: %d and %d", len(real), len(decoy))
	}
	sawCap := false
	for i := range real {
		if real[i] != decoy[i] {
			t.Errorf("step %d differs:\nreal:  %.400s\ndecoy: %.400s", i, real[i], decoy[i])
		}
		sawCap = sawCap || strings.Contains(html.UnescapeString(real[i]), msgDailyWrongCodes)
	}
	if !sawCap {
		t.Error("neither trace reached the daily cap")
	}
}

// Reaching the cap tells the administrators once, about an address that may
// sign in only; a decoy address reaching it tells nobody.
func TestDailyWrongCodeCapAlertsOnce(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, tick := dailyWrongServer(t)
	codeTrace(t, srv, tick, "nobody@outsider.com")
	if got := noticesAfter(sender, 0); len(got) != 0 {
		t.Fatalf("alerts for a decoy address: %+v", got)
	}
	codeTrace(t, srv, tick, "user@example.com")
	got := noticesAfter(sender, 1)
	if len(got) != 1 || got[0].To != "admin@example.com" ||
		got[0].Subject != "Sign-in codes for user@example.com have reached the daily limit on wrong codes" {
		t.Fatalf("alerts = %+v, want one to the administrator", got)
	}
	if !strings.Contains(got[0].Text, "reached the daily limit of 4 wrong sign-in codes") || !strings.Contains(got[0].Text, "/admin/access?email=user%40example.com") {
		t.Errorf("alert text:\n%s", got[0].Text)
	}
}

// An invitation's code step uses the same cap: at the cap the right code is
// refused on the invitation's own page, and "Send a new code" sends none.
func TestDailyWrongCodeCapOnAnInvitation(t *testing.T) {
	// Standard build only: invitations are closed in the demonstration build.
	standardOnly(t)
	srv, sender, ml, c := inviteAdmin(t)
	srv.cfg.OTPMaxAttempts = 10
	srv.cfg.OTPMaxDailyWrong = 3
	invite(t, c, adminInviteForm("k.lee@metro.example"))
	token := strings.TrimPrefix(inviteLinkIn(t, ml.waitFor(1, invitationsTo("k.lee@metro.example"))[0]), "/invite/")
	p := newClient(t, srv.Handler())
	sender.reset()
	p.postForm("/invite/send", url.Values{"token": {token}})
	code := sender.code()
	for i := 0; i < 3; i++ {
		p.postForm("/verify-code", url.Values{"code": {"nope"}, "token": {token}})
	}
	rec := p.postForm("/verify-code", url.Values{"code": {code}, "token": {token}})
	body := html.UnescapeString(rec.Body.String())
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(body, msgDailyWrongCodes) || !strings.Contains(body, "<b>Fellowship enquiries</b>") {
		t.Fatalf("the right code at the cap = %d:\n%s", rec.Code, body)
	}
	if p.cookies[session.SessionCookie] != nil {
		t.Fatal("the invitation was accepted at the daily cap")
	}
	srv.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	sender.reset()
	p.postForm("/invite/send", url.Values{"token": {token}})
	if n := sentCount(sender); n != 0 {
		t.Errorf("%d codes were sent for an invitation at the daily cap", n)
	}
}
