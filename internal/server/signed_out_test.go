package server

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

// signedOutCookie returns the sign-out mark a response sets: under its
// __Secure- name under TLS, and under its plain name without TLS.
func signedOutCookie(rec interface {
	Result() *http.Response
}) *http.Cookie {
	for _, ck := range rec.Result().Cookies() {
		if (ck.Name == "vps_signed_out" && !ck.Secure) || ck.Name == "__Secure-vps_signed_out" {
			return ck
		}
	}
	return nil
}

// Signing out marks the moment for the sites on the cookie domain, in a
// cookie their own script can read and that names nobody. No other response
// sets it.
func TestSignOutMarksTheMomentForTheSites(t *testing.T) {
	srv, sender := testServerWith(t, func(c *config.Config) { c.CookieInsecure = false })
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	for _, name := range []string{"vps_signed_out", "__Secure-vps_signed_out"} {
		if ck, ok := c.cookies[name]; ok {
			t.Fatalf("signing in set the sign-out mark: %+v", ck)
		}
	}
	before := time.Now().Add(-time.Second).Unix()
	rec := c.postForm("/logout", url.Values{})
	ck := signedOutCookie(rec)
	if ck == nil {
		t.Fatalf("sign-out set no mark: %q", rec.Header().Values("Set-Cookie"))
	}
	if ck.Name != "__Secure-vps_signed_out" || ck.HttpOnly || !ck.Secure || ck.Path != "/" || ck.Domain != "example.com" || ck.SameSite != http.SameSiteLaxMode || ck.MaxAge != 2592000 {
		t.Errorf("mark = %+v, want __Secure-, readable by script, Secure, Path /, the cookie domain, Lax, 30 days", ck)
	}
	// Until 30 June 2027 the mark is also set under its old name, for the
	// sites that read only that name.
	var plain *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "vps_signed_out" {
			plain = c
		}
	}
	if plain == nil || plain.Value != ck.Value || plain.Domain != ck.Domain || plain.MaxAge != ck.MaxAge || plain.HttpOnly || !plain.Secure {
		t.Errorf("the mark under its old name = %+v, want the same mark", plain)
	}
	at, err := strconv.ParseInt(ck.Value, 10, 64)
	if err != nil || at < before || at > time.Now().Unix()+1 {
		t.Errorf("mark value %q, want the sign-out time in Unix seconds and nothing else", ck.Value)
	}
	for _, path := range []string{"/login", "/welcome", "/verify"} {
		if ck := signedOutCookie(c.get(path, nil)); ck != nil {
			t.Errorf("%s set the sign-out mark", path)
		}
	}
}

// markOn returns the sign-out mark a response sets, as Unix seconds, or -1.
func markOn(t *testing.T, rec interface{ Result() *http.Response }) int64 {
	t.Helper()
	ck := signedOutCookie(rec)
	if ck == nil {
		return -1
	}
	if ck.HttpOnly || ck.Path != "/" || ck.Domain != "example.com" || ck.SameSite != http.SameSiteLaxMode || ck.MaxAge != 2592000 {
		t.Errorf("mark = %+v, want the same cookie a sign-out sets", ck)
	}
	v, err := strconv.ParseInt(ck.Value, 10, 64)
	if err != nil {
		t.Fatalf("mark value %q is not Unix seconds", ck.Value)
	}
	return v
}

// A session ended elsewhere ("Sign out everywhere" on another device) gives
// the browser that held it the sign-out mark the next time it is sent to sign
// in, at the moment the session ended, so the sites delete what they saved
// for it. The mark is sent once: a browser that carries it already is not
// sent it again.
func TestEndedSessionIsMarkedOnTheWayToSignIn(t *testing.T) {
	// Standard build only: the demonstration build serves its own /login page.
	standardOnly(t)
	srv, sender := testServer(t)
	phone, laptop := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, phone, sender, "amy@example.com", nil)
	loginAs(t, laptop, sender, "amy@example.com", nil)
	ended := time.Now().Add(time.Minute).Truncate(time.Second)
	srv.now = func() time.Time { return ended }
	phone.postForm("/logout", url.Values{"everywhere": {"1"}})

	later := ended.Add(time.Minute)
	srv.now = func() time.Time { return later }
	copyOf := clientWith(t, srv, laptop.cookies["vps_auth_session"])
	rec := verifyAny(t, srv, laptop)
	if rec.Code != http.StatusFound {
		t.Fatalf("the ended session still verifies: %d", rec.Code)
	}
	if got := markOn(t, rec); got != ended.Unix() {
		t.Errorf("mark on the way to sign-in = %d, want the moment the session ended (%d)", got, ended.Unix())
	}
	// The sign-in page marks a browser that goes there directly.
	if got := markOn(t, copyOf.get("/login", nil)); got != ended.Unix() {
		t.Errorf("mark on the sign-in page = %d, want %d", got, ended.Unix())
	}
	// A browser that already has as recent a mark is not sent another.
	again := clientWith(t, srv, copyOf.cookies["vps_auth_session"])
	again.cookies["vps_signed_out"] = &http.Cookie{Name: "vps_signed_out", Value: strconv.FormatInt(ended.Unix(), 10)}
	if got := markOn(t, verifyAny(t, srv, again)); got != -1 {
		t.Errorf("a browser with the mark already was sent it again: %d", got)
	}
	// An older mark (planted, or from an earlier sign-out) does not hold it back.
	again = clientWith(t, srv, copyOf.cookies["vps_auth_session"])
	again.cookies["vps_signed_out"] = &http.Cookie{Name: "vps_signed_out", Value: strconv.FormatInt(ended.Unix()-1, 10)}
	if got := markOn(t, verifyAny(t, srv, again)); got != ended.Unix() {
		t.Errorf("an older mark held back the new one: %d", got)
	}
}

// Every way a session is ended rather than left to expire marks the browser:
// an administrator ending a person's sessions (which survives a restart),
// signing out every other device, and the keyed endings a passkey's removal
// or a card's withdrawal use.
func TestEveryEndingIsMarked(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	anyGuard(t, srv)
	user, admin := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, user, sender, "amy@example.com", nil)
	loginAs(t, admin, sender, "admin@example.com", nil)
	srv.now = func() time.Time { return time.Now().Add(time.Second) }
	csrf := adminCSRF(t, admin, "/admin/access?email=amy%40example.com")
	admin.postForm("/admin/sessions/end", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}})
	stolen := map[string]*http.Cookie{"vps_auth_session": user.cookies["vps_auth_session"]}
	if markOn(t, verifyAny(t, srv, user)) < 0 {
		t.Error("an administrator's ending set no mark")
	}
	restarted, err := New(srv.cfg, srv.store, srv.sender)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = srv.now
	rc := &client{t: t, h: restarted.Handler(), cookies: stolen}
	if markOn(t, verifyAny(t, restarted, rc)) < 0 {
		t.Error("after a restart, the ended session set no mark")
	}

	// Signing out every other device marks the others, not this browser,
	// whose session goes on under a new token.
	phone, laptop := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, phone, sender, "bob@example.com", nil)
	loginAs(t, laptop, sender, "bob@example.com", nil)
	oldLaptop := clientWith(t, srv, laptop.cookies["vps_auth_session"])
	csrf = adminCSRF(t, laptop, "/sessions?confirm=others")
	laptop.postForm("/sessions/end-others", url.Values{"csrf": {csrf}})
	if markOn(t, verifyAny(t, srv, phone)) < 0 {
		t.Error("signing out every other device set no mark on the other device")
	}
	if rec := verifyAny(t, srv, laptop); rec.Code != http.StatusOK || markOn(t, rec) != -1 {
		t.Errorf("this browser was marked or ended: %d", rec.Code)
	}
	if markOn(t, verifyAny(t, srv, oldLaptop)) != -1 {
		t.Error("the token this browser gave up was marked as ended")
	}

	// The keyed ending a passkey's removal and a card's withdrawal use.
	tab := newClient(t, srv.Handler())
	loginAs(t, tab, sender, "cat@example.com", nil)
	if err := srv.endSessions(context.Background(), "cat@example.com", srv.now()); err != nil {
		t.Fatal(err)
	}
	if markOn(t, verifyAny(t, srv, tab)) < 0 {
		t.Error("a keyed ending set no mark")
	}
}

// A session that expires is not marked: the sites keep their saved pages for
// offline reading. Nor is a cookie that names no session, and the record of
// an ending is swept once the session would have expired.
func TestExpiryIsNotMarked(t *testing.T) {
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	gone := time.Now().Add(srv.cfg.SessionTTL + srv.cfg.SessionMaxAge + 48*time.Hour)
	srv.now = func() time.Time { return gone }
	if rec := verifyAny(t, srv, c); rec.Code != http.StatusFound || markOn(t, rec) != -1 {
		t.Errorf("an expired session: %d, mark %d; want sign-in and no mark", rec.Code, markOn(t, rec))
	}
	forged := clientWith(t, srv, &http.Cookie{Name: "vps_auth_session", Value: "not-a-session"})
	if markOn(t, verifyAny(t, srv, forged)) != -1 {
		t.Error("a cookie that names no session was marked")
	}

	// An ending is recorded until the session would have expired, then swept.
	srv.now = time.Now
	d := newClient(t, srv.Handler())
	loginAs(t, d, sender, "bob@example.com", nil)
	if err := srv.endSessions(context.Background(), "bob@example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	dCookie := d.cookies["vps_auth_session"]
	if markOn(t, verifyAny(t, srv, d)) < 0 {
		t.Fatal("the ending set no mark")
	}
	d.cookies["vps_auth_session"] = dCookie
	srv.now = func() time.Time { return gone }
	// Past the session's own expiry the record no longer counts, even
	// before it is swept.
	if markOn(t, verifyAny(t, srv, clientWith(t, srv, d.cookies["vps_auth_session"]))) != -1 {
		t.Error("an ended session past its expiry was marked before the sweep")
	}
	srv.sweepSessions(context.Background(), gone)
	if left, _ := srv.store.ListEndedSessions(context.Background(), time.Unix(0, 0)); len(left) != 0 {
		t.Errorf("%d ended-session records outlived their sessions", len(left))
	}
	if markOn(t, verifyAny(t, srv, d)) != -1 {
		t.Error("a session past its expiry was still marked")
	}
}

// A person whose access is withdrawn has their session ended at its next
// renewal, and that browser is marked as it is sent to sign in.
func TestWithdrawnAccessIsMarked(t *testing.T) {
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	unseedStaff(t, srv)
	srv.policy = authz.NewPolicy(nil)
	at := time.Now().Add(45 * time.Minute)
	srv.now = func() time.Time { return at }
	rec := c.get("/verify", anyGuard(t, srv))
	if rec.Code == http.StatusOK {
		t.Fatal("withdrawn access still admitted")
	}
	if got := markOn(t, rec); got != at.Unix() {
		t.Errorf("mark = %d, want the moment the session was ended (%d)", got, at.Unix())
	}
}

// If an ending is recorded but the session cannot then be deleted, the
// session goes on and is not marked, even at the sign-in page. Ended later,
// it is marked at the later time.
func TestFailedEndingIsNotMarked(t *testing.T) {
	srv, sender := testServer(t)
	anyGuard(t, srv)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	first := time.Now().Add(time.Minute).Truncate(time.Second)
	srv.now = func() time.Time { return first }
	real := srv.store
	srv.store = &rotationFailStore{Store: real, failDelete: true}
	if err := srv.endSessions(context.Background(), "amy@example.com", first); err == nil {
		t.Fatal("the failed ending reported success")
	}
	srv.store = real
	if rec := c.get("/login", nil); markOn(t, rec) != -1 {
		t.Error("a live session was marked at the sign-in page")
	}
	if rec := verifyAny(t, srv, c); rec.Code != http.StatusOK || markOn(t, rec) != -1 {
		t.Errorf("the live session: %d", rec.Code)
	}
	second := first.Add(time.Minute)
	srv.now = func() time.Time { return second }
	if err := srv.endSessions(context.Background(), "amy@example.com", second); err != nil {
		t.Fatal(err)
	}
	if got := markOn(t, verifyAny(t, srv, c)); got != second.Unix() {
		t.Errorf("mark = %d, want the later ending (%d)", got, second.Unix())
	}
	if got, _ := srv.store.ListEndedSessions(context.Background(), second); len(got) != 1 {
		t.Fatalf("%d records", len(got))
	} else {
		for _, x := range got {
			if x.At.Unix() != second.Unix() {
				t.Errorf("stored ending = %d, want the later %d", x.At.Unix(), second.Unix())
			}
		}
	}
}
