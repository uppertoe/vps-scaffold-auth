// Tests of the site's daily budget of wrong codes (OTP_MAX_DAILY_WRONG_SITE).

package server

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// The organisation's network in these tests. The test client's own address,
// 10.0.0.1, is outside it.
const orgNetIP = "192.0.2.10"

// siteServer is a server whose site budget is four wrong codes a day, with
// passkeys on, the organisation's network set, and a clock the test moves.
func siteServer(t *testing.T) (*Server, *captureSender, func(time.Duration)) {
	t.Helper()
	ranges, err := config.ParseNetworkRanges("org=192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	srv, sender := pkServer(t, func(c *config.Config) {
		c.OTPMaxDailyWrongSite = 4
		c.OTPResendCooldown = time.Second
		c.NetworkRanges = ranges
		c.NetworkNames = config.NetworkNamesAsWritten("org=192.0.2.0/24")
		c.RateLimitPerEmailCeiling = config.RateLimit{Count: 100, Window: time.Hour}
	})
	clock := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return clock }
	siteAlerts.Store(srv, captureOps(t, srv))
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
	waitForMail(t, srv)
}

// waitForMail waits until every email under way has been handed to the
// sender. Each send takes its slot before the request is answered and frees
// it once Send returns, so a caller that then resets the sender cannot have
// one of these arrive afterwards and be counted as its own.
func waitForMail(t *testing.T, srv *Server) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for len(srv.mailSlots) > 0 || len(srv.noticeSlots) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("emails were still being sent after 10 seconds")
		}
		time.Sleep(time.Millisecond)
	}
}

// siteAlerts is each siteServer's capture of the alerts to its operators.
var siteAlerts sync.Map

// pausedAlerts are the alerts sent so far that codes are paused.
func pausedAlerts(srv *Server) []capturedAlert {
	cap, _ := siteAlerts.Load(srv)
	var out []capturedAlert
	for _, m := range alertsAfter(cap.(*alertCapture), 0) {
		if m.title == "Sign-in codes are paused for new devices today" {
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
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender, tick := siteServer(t)
	for _, ip := range []string{"198.51.100.7", orgNetIP} {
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

// Once the budget is spent, a new device off the organisation's network is sent no
// code, and its right code is refused without a comparison, with the
// owner's message. The organisation's network, a device that has signed in with
// the address before, and a passkey all still sign in. The administrators
// are told once, and a new Server on the same database is still paused.
func TestSiteBudgetPausesNewDevicesOnly(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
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
	got := pausedAlerts(srv)
	if len(got) != 1 || !strings.Contains(got[0].body, "reached the daily limit of 4") {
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

	// The organisation's network.
	tick(2 * time.Second)
	onNet := newClient(t, srv.Handler())
	code = codeFrom(t, onNet, sender, "new@example.com", orgNetIP)
	if rec := onNet.postWith("/verify-code", url.Values{"code": {code}}, fromIP(orgNetIP)); code == "" || rec.Code != http.StatusFound {
		t.Errorf("the organisation's network while paused: code %q, %d", code, rec.Code)
	}
	// The browser that signed in with the address before, after signing
	// out.
	known.postForm("/logout", url.Values{})
	tick(2 * time.Second)
	code = codeFrom(t, known, sender, "known@example.com", "198.51.100.20")
	if rec := known.postWith("/verify-code", url.Values{"code": {code}}, fromIP("198.51.100.20")); code == "" || rec.Code != http.StatusFound {
		t.Errorf("a known browser while paused: code %q, %d", code, rec.Code)
	}
	// A passkey.
	if c, rec := passkeySignIn(t, srv, a, ""); rec.Code >= 400 || c.cookies[session.SessionCookie] == nil {
		t.Errorf("a passkey while paused = %d", rec.Code)
	}
	// More wrong codes, which are still counted, do not alert again.
	onNet2 := newClient(t, srv.Handler())
	tick(2 * time.Second)
	codeFrom(t, onNet2, sender, "x@example.com", orgNetIP)
	onNet2.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP(orgNetIP))
	if got := pausedAlerts(srv); len(got) != 1 {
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
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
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
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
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
	// Standard build only: invitations are closed in the demonstration build.
	standardOnly(t)
	srv, sender, ml, c := inviteAdmin(t)
	srv.cfg.OTPMaxDailyWrongSite = 2
	invite(t, c, adminInviteForm("k.lee@metro.example"))
	token := strings.TrimPrefix(inviteLinkIn(t, ml.waitFor(1, invitationsTo("k.lee@metro.example"))[0]), "/invite/")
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

// While paused, what exempts a browser is its own record of having signed in
// with the address, never the client address: another browser behind the
// same address (a NAT, public wifi) is answered the same for an address that
// has signed in there and for one that never could. The record vouches only
// for its own address, cannot be forged or extended, and lasts 30 days.
func TestSiteBudgetKnownDeviceIsTheBrowserNotTheIP(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender, tick := siteServer(t)
	const shared = "198.51.100.80"
	known := newClient(t, srv.Handler())
	tick(2 * time.Second)
	code := codeFrom(t, known, sender, "known@example.com", shared)
	if rec := known.postWith("/verify-code", url.Values{"code": {code}}, fromIP(shared)); rec.Code != http.StatusFound {
		t.Fatalf("first sign-in = %d", rec.Code)
	}
	mark := known.cookies[knownDeviceCookie]
	if mark == nil || !mark.HttpOnly || mark.SameSite != http.SameSiteLaxMode || mark.MaxAge != int(knownDeviceTTL.Seconds()) {
		t.Fatalf("known-device cookie = %+v", mark)
	}
	if strings.Contains(mark.Value, "known") {
		t.Error("the cookie names the address")
	}
	spendSiteBudget(t, srv, tick)

	// Another browser on the same address, with no cookie.
	answer := func(c *client, addr, guess string) (int, string) {
		tick(2 * time.Second)
		c.postWith("/request", url.Values{"email": {addr}}, fromIP(shared))
		rec := c.postWith("/verify-code", url.Values{"code": {guess}}, fromIP(shared))
		return rec.Code, strings.ReplaceAll(rec.Body.String(), addr, "ADDR")
	}
	ks, kb := answer(newClient(t, srv.Handler()), "known@example.com", "000000")
	ds, db := answer(newClient(t, srv.Handler()), "nobody@outsider.com", "000000")
	if ks != http.StatusTooManyRequests || ks != ds || kb != db || !strings.Contains(html.UnescapeString(kb), msgSitePaused) {
		t.Errorf("same address, no cookie: known %d, decoy %d; pages equal %v", ks, ds, kb == db)
	}

	// The browser that signed in: its address is checked, another is not.
	if st, _ := answer(known, "known@example.com", "nope"); st != http.StatusUnauthorized {
		t.Errorf("the known browser with its own address = %d, want 401 (compared)", st)
	}
	if st, _ := answer(known, "other@example.com", "nope"); st != http.StatusTooManyRequests {
		t.Errorf("the known browser with another address = %d, want 429", st)
	}

	// A tampered, re-dated or expired entry vouches for nothing.
	try := func(name, value string) {
		t.Helper()
		c := newClient(t, srv.Handler())
		c.cookies[knownDeviceCookie] = &http.Cookie{Name: knownDeviceCookie, Value: value}
		if st, _ := answer(c, "known@example.com", "nope"); st != http.StatusTooManyRequests {
			t.Errorf("%s: %d, want 429", name, st)
		}
	}
	raw, _ := base64.RawURLEncoding.DecodeString(mark.Value)
	flip := append([]byte(nil), raw...)
	flip[len(flip)-1] ^= 1
	try("a changed MAC", base64.RawURLEncoding.EncodeToString(flip))
	later := append([]byte(nil), raw...)
	// Later, but still in the past: only the MAC can tell.
	binary.BigEndian.PutUint64(later, binary.BigEndian.Uint64(raw)+4)
	try("a changed issue time", base64.RawURLEncoding.EncodeToString(later))
	try("an entry from 31 days ago", srv.knownDeviceEntry("known@example.com", srv.now().Add(-31*24*time.Hour).Unix()))
	try("an entry from the future", srv.knownDeviceEntry("known@example.com", srv.now().Add(time.Hour).Unix()))
	try("an entry made with another key", func() string {
		key := srv.cfg.SessionSecret
		defer func() { srv.cfg.SessionSecret = key }()
		srv.cfg.SessionSecret = []byte("another-secret-another-secret-00")
		return srv.knownDeviceEntry("known@example.com", srv.now().Unix())
	}())
	// A copy of the real entry still works: the cookie is the browser's.
	c := newClient(t, srv.Handler())
	c.cookies[knownDeviceCookie] = &http.Cookie{Name: knownDeviceCookie, Value: mark.Value}
	if st, _ := answer(c, "known@example.com", "nope"); st != http.StatusUnauthorized {
		t.Errorf("an untouched copy of the entry = %d, want 401", st)
	}
	// The listed network still works without a cookie.
	h := newClient(t, srv.Handler())
	tick(2 * time.Second)
	code = codeFrom(t, h, sender, "nocookie@example.com", orgNetIP)
	if rec := h.postWith("/verify-code", url.Values{"code": {code}}, fromIP(orgNetIP)); code == "" || rec.Code != http.StatusFound {
		t.Errorf("the listed network while paused: code %q, %d", code, rec.Code)
	}
}

// A browser keeps the newest few addresses, one entry each, and a guest's
// sign-in marks nothing.
func TestKnownDeviceCookieKeepsTheNewestAddresses(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender, tick := siteServer(t)
	c := newClient(t, srv.Handler())
	addrs := []string{"a1@example.com", "a2@example.com", "a3@example.com", "a4@example.com", "a5@example.com", "a6@example.com", "a2@example.com"}
	for _, a := range addrs {
		tick(2 * time.Second)
		code := codeFrom(t, c, sender, a, "198.51.100.90")
		c.postWith("/verify-code", url.Values{"code": {code}}, fromIP("198.51.100.90"))
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(c.cookies[knownDeviceCookie])
	if n := strings.Count(c.cookies[knownDeviceCookie].Value, ".") + 1; n != knownDeviceMax {
		t.Errorf("%d entries, want %d", n, knownDeviceMax)
	}
	for a, want := range map[string]bool{"a1@example.com": false, "a2@example.com": true, "a3@example.com": true, "a6@example.com": true} {
		if got := srv.knownDevice(req, a, srv.now()); got != want {
			t.Errorf("knownDevice(%s) = %v, want %v", a, got, want)
		}
	}

	g, gsender := guestServer(t)
	gc := newClient(t, g.Handler())
	loginGuest(t, gc, gsender, strangerAddr)
	if gc.cookies[knownDeviceCookie] != nil {
		t.Error("a guest's sign-in set the known-device cookie")
	}
}
