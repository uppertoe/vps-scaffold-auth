package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"

	"github.com/uppertoe/vps-scaffold-auth/internal/totp"
)

// provisionTOTP stores an encrypted secret for email using the same crypto the
// server uses, and returns the raw secret so the test can generate codes.
func provisionTOTP(t *testing.T, srv *Server, email string) string {
	t.Helper()
	en, err := totp.Enroll("example.com", email)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := srv.secrets.Seal(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	setTOTPSecret(t, srv.store, email, sealed)
	return en.Secret
}

// stepUp takes an administrator through the admin door with the given TOTP
// code, returning the POST's response.
func stepUp(t *testing.T, c *client, code, rd string) *httptest.ResponseRecorder {
	t.Helper()
	page := c.get("/totp?rd="+url.QueryEscape(rd), nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET /totp = %d, want 200 (the admin door); loc=%q", page.Code, page.Header().Get("Location"))
	}
	return c.postForm("/totp", url.Values{"code": {code}, "rd": {rd}, "csrf": {extractCSRF(t, page.Body.String())}})
}

// Signing in never asks an administrator for the authenticator code: the
// email code alone opens every site that admits staff, and the session is an
// ordinary user's until the admin door. The admin pages send the
// administrator to the door, which returns them where they were.
func TestAdminSignsInWithoutTOTP(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	provisionTOTP(t, srv, "admin@example.com")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", url.Values{"rd": {"https://app.example.com/warehouse"}})

	rec := c.get("/verify", anyGuard(t, srv))
	if rec.Code != http.StatusOK || sessionOf(t, srv, c).Groups != "user" {
		t.Fatalf("staff route = %d groups=%q, want 200 user", rec.Code, sessionOf(t, srv, c).Groups)
	}
	rec = c.get("/admin/break", nil)
	want := "https://auth.example.com/totp?rd=" + url.QueryEscape("https://auth.example.com/admin/break")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != want {
		t.Fatalf("/admin = %d loc=%q, want %q", rec.Code, rec.Header().Get("Location"), want)
	}
	// Someone who is not an administrator is denied the door.
	u := newClient(t, srv.Handler())
	loginAs(t, u, sender, "user@example.com", nil)
	if rec := u.get("/totp", nil); !strings.Contains(rec.Header().Get("Location"), "/denied") {
		t.Fatalf("staff at the admin door: %d loc=%q, want /denied", rec.Code, rec.Header().Get("Location"))
	}
}

// The admin door with a provisioned secret: a valid code gives the session the
// admin tier and returns to the page asked for.
func TestAdminDoorGivesAdminTier(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	secret := provisionTOTP(t, srv, "admin@example.com")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)

	page := c.get("/totp?rd="+url.QueryEscape("https://db.example.com/x"), nil)
	if !strings.Contains(page.Body.String(), "Open the admin pages") ||
		!strings.Contains(page.Body.String(), `name="rd" value="https://db.example.com/x"`) {
		t.Fatalf("admin door page:\n%s", page.Body.String())
	}
	rec := stepUp(t, c, totpNow(t, secret, time.Now()), "https://db.example.com/x")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://db.example.com/x" {
		t.Fatalf("/totp = %d loc=%q, want 302 to the page asked for", rec.Code, rec.Header().Get("Location"))
	}
	rec = c.get("/verify", anyGuard(t, srv))
	if rec.Code != http.StatusOK || !strings.HasPrefix(sessionOf(t, srv, c).Groups, "admin") {
		t.Fatalf("staff route after the door = %d groups=%q", rec.Code, sessionOf(t, srv, c).Groups)
	}
	if rec := c.get("/admin/break", nil); rec.Code != http.StatusOK {
		t.Fatalf("/admin after the door = %d, want 200", rec.Code)
	}
	// The door, visited again, goes straight on.
	if rec := c.get("/totp", nil); rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://auth.example.com/admin/" {
		t.Fatalf("door with the tier held = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	// A second tap of the same submission goes on too, although the code is spent.
	rec = c.postForm("/totp", url.Values{"code": {totpNow(t, secret, time.Now())}, "rd": {"https://db.example.com/x"}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://db.example.com/x" {
		t.Fatalf("second tap = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
}

// The admin tier lasts adminStepMaxAge from the second step, however long the
// session lasts; then the admin group leaves the apps' headers at once and
// the admin pages ask again. The session itself carries on.
func TestAdminTierLapsesAfterTwelveHours(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	srv.cfg.SessionRememberTTL = 30 * 24 * time.Hour
	secret := provisionTOTP(t, srv, "admin@example.com")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", url.Values{"remember": {"1"}})
	if rec := stepUp(t, c, totpNow(t, secret, time.Now()), ""); rec.Code != http.StatusFound {
		t.Fatalf("/totp = %d", rec.Code)
	}
	srv.now = func() time.Time { return time.Now().Add(adminStepMaxAge - time.Minute) }
	if rec := c.get("/admin/break", nil); rec.Code != http.StatusOK {
		t.Fatalf("/admin just inside the limit = %d, want 200", rec.Code)
	}
	srv.now = func() time.Time { return time.Now().Add(adminStepMaxAge + time.Minute) }
	rec := c.get("/verify", anyGuard(t, srv))
	if rec.Code != http.StatusOK || sessionOf(t, srv, c).Groups != "user" {
		t.Fatalf("staff route after the limit = %d groups=%q, want 200 user", rec.Code, sessionOf(t, srv, c).Groups)
	}
	if rec := c.get("/admin/break", nil); !strings.Contains(rec.Header().Get("Location"), "/totp?rd=") {
		t.Fatalf("/admin after the limit: %d loc=%q, want the admin door", rec.Code, rec.Header().Get("Location"))
	}
}

// Removing an address from ADMIN_EMAILS takes the admin group out of the apps'
// headers at the next request, not at the next scheduled renewal.
func TestDemotedAdminLosesAdminGroupAtNextRequest(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	secret := provisionTOTP(t, srv, "admin@example.com")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	stepUp(t, c, totpNow(t, secret, time.Now()), "")
	if g := groupsAfter(t, srv, c, anyGuard(t, srv)); !strings.HasPrefix(g, "admin") {
		t.Fatalf("before demotion: groups=%q, want admin", g)
	}
	srv.policy = authz.NewPolicy(nil)
	rec := c.get("/verify", anyGuard(t, srv))
	if rec.Code != http.StatusOK || sessionOf(t, srv, c).Groups != "user" {
		t.Fatalf("after demotion = %d groups=%q, want 200 user", rec.Code, sessionOf(t, srv, c).Groups)
	}
}

// An administrator with no authenticator signs in as staff, and the admin
// door asks for a setup code, never anything the email sign-in supplies:
// nothing is self-enrolled from the inbox, and an attempt with nothing but
// the session (an empty or guessed code) makes no secret.
func TestTOTPNoSelfEnrolment(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	rec := c.get("/totp", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), msgSetupTitle) || strings.Contains(rec.Body.String(), "<svg") {
		t.Fatalf("door without a secret = %d:\n%s", rec.Code, rec.Body.String())
	}
	csrf := extractCSRF(t, rec.Body.String())
	for _, code := range []string{"", "000000", sender.code()} {
		if rec := c.postForm("/totp/setup", url.Values{"code": {code}, "csrf": {csrf}}); rec.Code != http.StatusUnauthorized {
			t.Errorf("setup code %q = %d, want 401", code, rec.Code)
		}
	}
	if _, ok, _ := srv.store.GetTOTPPending(context.Background(), sessionOf(t, srv, c).SID); ok {
		t.Error("a pending secret was made without a setup code")
	}
	if _, ok, _ := srv.store.GetTOTPSecret(context.Background(), "admin@example.com"); ok {
		t.Error("a TOTP secret was self-enrolled")
	}
	if rec := c.get("/admin/break", nil); rec.Code == http.StatusOK {
		t.Error("the admin pages opened without a second factor")
	}
}

// A TOTP code stays valid for its whole step; a second use of the same code is
// refused, even in another session.
func TestTOTPCodeCannotBeReplayed(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	secret := provisionTOTP(t, srv, "admin@example.com")
	code := totpNow(t, secret, time.Now())
	try := func() int {
		c := newClient(t, srv.Handler())
		loginAs(t, c, sender, "admin@example.com", nil)
		return stepUp(t, c, code, "").Code
	}
	if got := try(); got != http.StatusFound {
		t.Fatalf("first use = %d, want 302", got)
	}
	if got := try(); got != http.StatusUnauthorized {
		t.Fatalf("replayed code = %d, want 401", got)
	}
}

// The replay guard is kept in the database: a code used at the admin door is
// refused on another browser after a restart, which empties the gateway's
// memory (G84). Before the fix, the restart let it through.
func TestTOTPCodeRefusedAfterARestart(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	secret := provisionTOTP(t, srv, "admin@example.com")
	code := totpNow(t, secret, time.Now())
	first := newClient(t, srv.Handler())
	loginAs(t, first, sender, "admin@example.com", nil)
	if got := stepUp(t, first, code, "").Code; got != http.StatusFound {
		t.Fatalf("first use = %d, want 302", got)
	}
	restarted, err := New(srv.cfg, srv.store, sender)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = srv.now
	again := newClient(t, restarted.Handler())
	loginAs(t, again, sender, "admin@example.com", nil)
	rec := stepUp(t, again, code, "")
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "already been used") {
		t.Fatalf("the code after a restart = %d, want 401 already used", rec.Code)
	}
	if again.get("/admin/break", nil).Code == http.StatusOK {
		t.Fatal("the replayed code gave the admin tier")
	}
}

// stepFails fails UseTOTPStep, as a database that cannot be written would.
type stepFails struct{ store.Store }

func (stepFails) UseTOTPStep(context.Context, string, string, int64, int64) (bool, bool, error) {
	return false, false, errors.New("disk full")
}

// A code whose step cannot be recorded passes nothing: the step is written
// before the admin step is granted, so a crash or a failed write cannot leave
// a granted step whose code could be used again.
func TestTOTPCodeStepUnrecordedGrantsNothing(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	secret := provisionTOTP(t, srv, "admin@example.com")
	real := srv.store
	srv.store = stepFails{real}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	code := totpNow(t, secret, time.Now())
	if rec := stepUp(t, c, code, ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a code whose step could not be recorded = %d, want 503", rec.Code)
	}
	if c.get("/admin/break", nil).Code == http.StatusOK {
		t.Fatal("a code whose step could not be recorded gave the admin tier")
	}
	// The code is remembered only once its step is written, so the same code
	// passes once the database can be written again.
	srv.store = real
	if rec := stepUp(t, c, code, ""); rec.Code != http.StatusFound {
		t.Fatalf("the same code after the write recovered = %d, want 302", rec.Code)
	}
}

// A stored step far beyond the clock, as a clock that ran ahead would leave,
// does not lock the administrator out: the next right code replaces it.
func TestTOTPStepAheadOfTheClockIsReplaced(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	secret := provisionTOTP(t, srv, "admin@example.com")
	sealed, _, err := srv.store.GetTOTPSecret(context.Background(), "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := srv.store.UseTOTPStep(context.Background(), "admin@example.com", sealed, totp.MaxStep()+totpAheadSteps+1, 1<<40); err != nil || !ok {
		t.Fatalf("storing a step ahead: %v, %v", ok, err)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	if rec := stepUp(t, c, totpNow(t, secret, time.Now()), ""); rec.Code != http.StatusFound {
		t.Fatalf("a right code after a step stored ahead = %d, want 302", rec.Code)
	}
}

// Two browsers posting one code at the same moment: exactly one passes the
// step, whatever the memory guard decides, since the stored step is written
// in one statement.
func TestTOTPCodeRacedOnTwoBrowsers(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	secret := provisionTOTP(t, srv, "admin@example.com")
	code := totpNow(t, secret, time.Now())
	for round := 0; round < 5; round++ {
		// The memory guard is emptied each round, as a restart would, so
		// only the stored step stands between the two.
		srv.totpReplay = newTOTPReplay(func() time.Time { return srv.now() })
		var forms [2]url.Values
		var cs [2]*client
		for i := range cs {
			cs[i] = newClient(t, srv.Handler())
			loginAs(t, cs[i], sender, "admin@example.com", nil)
			page := cs[i].get("/totp", nil)
			forms[i] = url.Values{"code": {code}, "csrf": {extractCSRF(t, page.Body.String())}}
		}
		var wg sync.WaitGroup
		var codes [2]int
		start := make(chan struct{})
		for i := range cs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				codes[i] = cs[i].postForm("/totp", forms[i]).Code
			}(i)
		}
		close(start)
		wg.Wait()
		passed := 0
		for _, c := range codes {
			if c == http.StatusFound {
				passed++
			}
		}
		want := 0
		if round == 0 {
			want = 1
		}
		if passed != want {
			t.Fatalf("round %d: %d browsers passed the step with one code (%v), want %d", round, passed, codes, want)
		}
	}
}

// The door's form needs its CSRF token and the same-origin check, and a POST
// with no session goes to sign in with the door as the destination.
func TestAdminDoorNeedsTokenAndSession(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	secret := provisionTOTP(t, srv, "admin@example.com")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	c.get("/totp", nil) // sets the CSRF cookie
	rec := c.postForm("/totp", url.Values{"code": {totpNow(t, secret, time.Now())}, "csrf": {"forged"}})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("forged token = %d, want 403", rec.Code)
	}
	if rec := c.get("/admin/break", nil); rec.Code == http.StatusOK {
		t.Fatal("a forged token gave the admin tier")
	}
	rec = c.postWith("/totp", url.Values{"code": {totpNow(t, secret, time.Now())}}, map[string]string{"Origin": "https://evil.example.org"})
	if rec.Code == http.StatusFound {
		t.Fatalf("cross-origin POST = %d, want refused", rec.Code)
	}
	anon := newClient(t, srv.Handler())
	rec = anon.postForm("/totp", url.Values{"code": {"123456"}, "rd": {"https://db.example.com/"}})
	want := "https://auth.example.com/login?rd=" + url.QueryEscape("https://auth.example.com/totp?rd="+url.QueryEscape("https://db.example.com/"))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != want {
		t.Fatalf("no session = %d loc=%q, want %q", rec.Code, rec.Header().Get("Location"), want)
	}
}

// Turning TOTP on takes the admin tier from every session that lacks the
// second step, at its next request, and the admin door restores it.
func TestEnablingTOTPReChallengesExistingAdminSession(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t) // TOTP off: the email code alone gives the admin tier
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	if g := groupsAfter(t, srv, c, anyGuard(t, srv)); !strings.HasPrefix(g, "admin") {
		t.Fatalf("/verify before enabling TOTP: groups=%q, want admin", g)
	}
	if rec := c.get("/admin/break", nil); rec.Code != http.StatusOK {
		t.Fatalf("/admin before enabling TOTP = %d, want 200", rec.Code)
	}
	srv.cfg.TOTPEnabled = true
	secret := provisionTOTP(t, srv, "admin@example.com")
	if g := groupsAfter(t, srv, c, anyGuard(t, srv)); g != "user" {
		t.Fatalf("staff route after enabling TOTP: groups=%q, want user", g)
	}
	if rec := c.get("/admin/break", nil); !strings.Contains(rec.Header().Get("Location"), "/totp?rd=") {
		t.Fatalf("/admin after enabling TOTP: loc=%q, want the admin door", rec.Header().Get("Location"))
	}
	if rec := stepUp(t, c, totpNow(t, secret, time.Now()), ""); rec.Code != http.StatusFound {
		t.Fatalf("/totp = %d", rec.Code)
	}
	if g := groupsAfter(t, srv, c, anyGuard(t, srv)); !strings.HasPrefix(g, "admin") {
		t.Fatalf("/verify after the door: groups=%q, want admin", g)
	}
}

// The per-account TOTP cap holds under concurrency: however many submissions
// arrive together, at most OTP_MAX_ATTEMPTS codes are checked within the
// window and the rest are refused as locked out. The attempt is reserved
// before the check, so there is no window in which every submission passes a
// not-yet-updated counter.
func TestTOTPAttemptCapHoldsUnderConcurrency(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	provisionTOTP(t, srv, "admin@example.com")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	tok := extractCSRF(t, c.get("/totp", nil).Body.String())
	form := url.Values{"code": {"000000"}, "csrf": {tok}}.Encode()

	const n = 60
	start := make(chan struct{})
	codes := make(chan int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodPost, "/totp", strings.NewReader(form))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.RemoteAddr = "192.0.2.1:1234"
			for _, ck := range c.cookies {
				req.AddCookie(ck)
			}
			rr := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rr, req)
			codes <- rr.Code
		}()
	}
	close(start)
	wg.Wait()
	close(codes)
	checked, locked := 0, 0
	for code := range codes {
		switch code {
		case http.StatusUnauthorized:
			checked++
		case http.StatusTooManyRequests:
			locked++
		}
	}
	if checked > srv.cfg.OTPMaxAttempts {
		t.Fatalf("%d codes were checked, cap is %d", checked, srv.cfg.OTPMaxAttempts)
	}
	if checked+locked != n {
		t.Errorf("checked %d + locked %d != %d submissions", checked, locked, n)
	}
}

// reserveFails is a store whose attempt reservation always errors, standing in
// for a database that cannot be written to.
type reserveFails struct{ store.Store }

func (reserveFails) ReserveTOTPAttempt(context.Context, string, time.Duration, time.Time) (int, error) {
	return 0, errors.New("disk full")
}

// When an attempt cannot be recorded the code is not checked at all: the cap
// must not switch off during a store outage. The admin gets a temporary
// refusal and no admin tier, even with the correct code.
func TestTOTPRefusesWhenAttemptCannotBeRecorded(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	secret := provisionTOTP(t, srv, "admin@example.com")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	tok := extractCSRF(t, c.get("/totp", nil).Body.String())

	srv.store = reserveFails{srv.store}
	rec := c.postForm("/totp", url.Values{"code": {totpNow(t, secret, time.Now())}, "csrf": {tok}})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/totp with a failing store = %d, want 503", rec.Code)
	}
	if got := groupsAfter(t, srv, c, anyGuard(t, srv)); got != "user" {
		t.Fatalf("groups = %q: the admin tier was given although the attempt could not be recorded", got)
	}
	if !strings.Contains(rec.Body.String(), "try again in a moment") {
		t.Errorf("refusal page lacks the retry message:\n%s", rec.Body.String())
	}
}

// An authenticator secret stored in clear is never used: the administrator
// cannot pass the step, even with a right code, the refusal is logged, and
// the stored value is left as it was rather than sealed in place.
func TestUnsealedTOTPSecretFailsClosed(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.TOTPEnabled = true
	en, err := totp.Enroll("example.com", "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sealed, err := srv.secrets.Seal(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	setTOTPSecret(t, srv.store, "admin@example.com", sealed)
	logs := proclogtest.Capture(t)

	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	// The door is drawn while the secret is sealed; then the secret is put
	// back in clear, as a database from before encryption held it.
	page := c.get("/totp", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET /totp = %d", page.Code)
	}
	setTOTPSecret(t, srv.store, "admin@example.com", en.Secret)
	rec := c.postForm("/totp", url.Values{"code": {totpNow(t, en.Secret, time.Now())}, "csrf": {extractCSRF(t, page.Body.String())}})
	if rec.Code == http.StatusFound {
		t.Fatalf("a right code against a secret in clear passed the step: %d", rec.Code)
	}
	if rec := c.get("/totp", nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("GET /totp with a secret in clear = %d, want 500", rec.Code)
	}
	if rec := c.get("/admin/break", nil); rec.Code == http.StatusOK {
		t.Fatal("a secret in clear gave the admin tier")
	}
	if !strings.Contains(logs.Text(t), "ERROR totp secret cannot be opened email=admin@example.com ") {
		t.Errorf("the refusal was not logged: %q", logs.String())
	}
	if stored, _, _ := srv.store.GetTOTPSecret(ctx, "admin@example.com"); stored != en.Secret {
		t.Errorf("the stored value was changed to %q", stored)
	}
}

// A card whose stored code is in clear draws no QR, as before.
func TestUnsealedCardCodeDrawsNoQR(t *testing.T) {
	srv, sender := testServer(t)
	id, err := srv.store.CreateBreakGlassCode(context.Background(), store.BreakGlassCode{
		Label: "Workshop 9", App: "handbook", Role: store.RoleUser, TokenEnc: "in-clear", TokenHash: "h9",
	})
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	sid := strconv.FormatInt(id, 10)
	for _, f := range []string{"qr.png", "pdf", "card.svg"} {
		rec := c.get("/admin/break/"+sid+"/"+f, nil)
		if rec.Code == http.StatusOK {
			t.Errorf("%s of a card with its code in clear = 200", f)
		}
	}
}
