package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// legacyRemoval is when the conversion of old-format cookies is to be
// removed. It must fall after legacyCutoff plus legacyLongestTTL
// (30 December 2026 12:00Z), since no old cookie, genuine or forged, is
// converted after that; a week is kept as margin.
var legacyRemoval = time.Date(2027, time.January, 6, 0, 0, 0, 0, time.UTC)

// A reminder: after 6 January 2027 this test fails until the conversion is
// removed. Remove session_legacy.go, session.ReadLegacySession and
// EncodeLegacySession, the old-cookie branch of resolveSession, the cutoff
// writes in endSessions and the session_cutoffs rows other than groupsKey,
// the tests of the conversion, and the e2e old-cookie fixtures
// (oldCookieIssued); rows G1 and G38 say what goes.
func TestOldCookieConversionIsRemovedAfter6January2027(t *testing.T) {
	// The last gateway to stop issuing old cookies first deployed a build
	// with the sessions table on 28 November 2026 at 11:42 UTC (see
	// legacyCutoff); the cutoff keeps two days' margin after it.
	lastIssued := time.Date(2026, time.November, 28, 11, 42, 0, 0, time.UTC)
	if legacyCutoff.Before(lastIssued.Add(48 * time.Hour)) {
		t.Fatalf("legacyCutoff %v leaves less than two days after the last server stopped issuing old cookies (%v), and would sign people out", legacyCutoff, lastIssued)
	}
	// Every live gateway's SESSION_REMEMBER_TTL was 720h when it last issued
	// an old cookie, and no genuine lifetime was longer.
	if legacyLongestTTL < 720*time.Hour {
		t.Fatalf("legacyLongestTTL %v is shorter than the 720h a genuine old cookie could carry, and would sign people out", legacyLongestTTL)
	}
	if end := legacyCutoff.Add(legacyLongestTTL); !end.Before(legacyRemoval) {
		t.Fatalf("an old cookie can still be converted until %v, after the removal date %v; move the date", end, legacyRemoval)
	}
	if time.Now().After(legacyRemoval) {
		t.Fatal("the conversion of old-format session cookies was to be removed after 6 January 2027; see the comment on this test")
	}
}

// An old cookie claiming what no build before the sessions table could have
// written can only have been signed by someone holding SESSION_SECRET: a
// sign-in or issue time at or after legacyCutoff, an admin step after its
// issue time or at or after the cutoff, a lifetime longer than any genuine
// one, or an expiry later than its issue time plus its lifetime or later than
// the cutoff plus the longest lifetime. Each is refused, admin step and all,
// and leaves no session. A genuine one from before the cutoff still converts
// after it, so nobody is signed out.
func TestForgedOldCookieAfterTheCutoffIsRefused(t *testing.T) {
	srv, _ := testServerWith(t, func(c *config.Config) { c.SessionMaxAge = 90 * 24 * time.Hour })
	now := legacyCutoff.Add(time.Hour)
	srv.now = func() time.Time { return now }
	guard := anyGuard(t, srv)
	at := func(d time.Duration) int64 { return legacyCutoff.Add(d).Unix() }
	// admin is an administrator's old cookie issued at iat for a day, with
	// its admin step at step. Only the times given differ from a genuine one.
	admin := func(auth, iat, step int64) *client {
		id := session.Identity{Email: "admin@example.com", Groups: "admin", TOTP: true, Step: step, Auth: auth, Iat: iat, TTL: 24 * 3600}
		return clientWith(t, srv, legacyCookie(t, srv, id, time.Unix(iat+24*3600, 0)))
	}
	withExp := func(id session.Identity, exp time.Time) *client {
		return clientWith(t, srv, legacyCookie(t, srv, id, exp))
	}
	// The review's forgery: signed in and issued just before the cutoff, with
	// an admin step in 2100, a 90-day lifetime and an expiry in 2100.
	far := time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC)
	review := session.Identity{Email: "admin@example.com", Groups: "admin", TOTP: true, Step: far.Unix(), Auth: at(-time.Minute), Iat: at(-time.Second), TTL: int64((90 * 24 * time.Hour).Seconds())}
	// A cookie that differs from a genuine one in its expiry alone.
	plain := session.Identity{Email: "admin@example.com", Groups: "admin", TOTP: true, Step: at(-time.Hour), Auth: at(-time.Hour), Iat: at(-time.Minute), TTL: int64((720 * time.Hour).Seconds())}
	forged := map[string]*client{
		"signed in at the cutoff":                admin(at(0), at(0), at(0)),
		"signed in after the cutoff":             admin(at(time.Minute), at(time.Minute), at(time.Minute)),
		"signed in before, issued at the cutoff": admin(at(-time.Hour), at(0), at(-time.Hour)),
		"signed in before, issued after":         admin(at(-time.Hour), at(30*time.Minute), at(-time.Hour)),
		"signed in at the cutoff, issued before": admin(at(0), at(-time.Hour), at(-time.Hour)),
		"signed in after, issued before":         admin(at(time.Hour), at(-time.Hour), at(-time.Hour)),
		"an admin step after its issue":          admin(at(-2*time.Hour), at(-time.Hour), at(-time.Hour)+1),
		"an admin step after the cutoff":         admin(at(-2*time.Hour), at(-time.Hour), at(time.Hour)),
		"the review's forgery":                   withExp(review, far),
		"an expiry after its issue plus its TTL": withExp(plain, time.Unix(plain.Iat+plain.TTL+2, 0)),
		"an expiry after the cutoff plus 720h":   withExp(func() session.Identity { p := plain; p.TTL = 0; return p }(), legacyCutoff.Add(legacyLongestTTL+time.Second)),
		"signed in after its issue":              admin(at(-time.Hour), at(-2*time.Hour), at(-2*time.Hour)),
		"a card session longer than 12h":         withExp(session.Identity{Email: "breakglass:W", Groups: "bg", Kind: session.KindBreakGlass, Card: 5, Auth: at(-time.Minute), Iat: at(-time.Minute), TTL: 12*3600 + 1}, time.Unix(at(-time.Minute)+12*3600+1, 0)),
		"a card session with no lifetime":        withExp(session.Identity{Email: "breakglass:W", Groups: "bg", Kind: session.KindBreakGlass, Card: 5, Auth: at(-time.Minute), Iat: at(-time.Minute)}, now.Add(time.Hour)),
		"a lifetime longer than 720h":            withExp(func() session.Identity { p := plain; p.TTL += 1; return p }(), time.Unix(plain.Iat+plain.TTL, 0)),
		"a member signed in after the cutoff":    withExp(session.Identity{Email: "m@stranger.org", Groups: "user", Kind: session.KindMember, Auth: at(time.Second), Iat: at(time.Second)}, now.Add(time.Hour)),
		"a break-glass grant after the cutoff":   withExp(session.Identity{Email: "breakglass:W", Groups: "bg", Kind: session.KindBreakGlass, Card: 5, Auth: at(time.Second), Iat: at(time.Second), TTL: 900}, time.Unix(at(time.Second)+900, 0)),
	}
	for name, c := range forged {
		if rec := c.get("/verify", guard); rec.Code != http.StatusFound {
			t.Errorf("%s: forged old cookie admitted at /verify: %d", name, rec.Code)
		}
		if rec := c.get("/admin/", nil); rec.Code == http.StatusOK {
			t.Errorf("%s: forged old cookie opened the admin pages", name)
		}
	}
	if n := len(srv.liveSessionsNow("", srv.now())); n != 0 {
		t.Fatalf("%d sessions made from forged old cookies", n)
	}

	// The same cookie with a genuine expiry converts: a remembered
	// administrator, issued a minute before the cutoff, with an earlier step.
	// admin() with genuine times converts, so each refusal above is the
	// forged field's alone.
	if rec := admin(at(-2*time.Hour), at(-time.Hour), at(-time.Hour)).get("/verify", guard); rec.Code != http.StatusOK {
		t.Fatalf("admin() with genuine times was refused: %d", rec.Code)
	}
	exp := time.Unix(plain.Iat+plain.TTL, 0)
	if _, ok := readWith(srv, legacyCookie(t, srv, plain, exp)); !ok {
		t.Fatal("a genuine old cookie from before the cutoff was refused")
	}
	n := 0
	for _, x := range srv.liveSessionsNow("admin@example.com", srv.now()) {
		if x.SignedIn.Unix() == plain.Auth && x.TTL == legacyLongestTTL && x.Expires.Equal(exp) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("converted rows = %+v", srv.liveSessionsNow("admin@example.com", srv.now()))
	}
	if rec := withExp(plain, exp).get("/verify", guard); rec.Code != http.StatusOK {
		t.Fatalf("the genuine old cookie was refused at /verify: %d", rec.Code)
	}
}

// SESSION_MAX_AGE still ends an old cookie from before the cutoff.
func TestOldCookieMaxAgeStillApplies(t *testing.T) {
	srv, _ := testServerWith(t, func(c *config.Config) { c.SessionMaxAge = 7 * 24 * time.Hour })
	now := legacyCutoff.Add(time.Hour)
	srv.now = func() time.Time { return now }
	guard := anyGuard(t, srv)
	old := func(email string, auth time.Time) *client {
		iat := legacyCutoff.Add(-time.Minute).Unix()
		id := session.Identity{Email: email, Groups: "user", Auth: auth.Unix(), Iat: iat, TTL: 24 * 3600}
		return clientWith(t, srv, legacyCookie(t, srv, id, time.Unix(iat+24*3600, 0)))
	}
	if rec := old("within@example.com", now.Add(-7*24*time.Hour+time.Hour)).get("/verify", guard); rec.Code != http.StatusOK {
		t.Errorf("an old cookie within SESSION_MAX_AGE was refused: %d", rec.Code)
	}
	if rec := old("past@example.com", now.Add(-7*24*time.Hour-time.Hour)).get("/verify", guard); rec.Code != http.StatusFound {
		t.Errorf("an old cookie past SESSION_MAX_AGE was admitted: %d", rec.Code)
	}
	if n := liveCount(srv, "past@example.com"); n != 0 {
		t.Errorf("%d rows made from an old cookie past SESSION_MAX_AGE", n)
	}
}

// legacyEnded refuses on the cutoff alone, whatever else the cookie holds.
func TestLegacyEndedAtTheCutoff(t *testing.T) {
	now := legacyCutoff.Add(time.Hour)
	for _, tc := range []struct {
		auth, iat time.Duration
		ended     bool
	}{
		{-time.Hour, -time.Second, false},
		{-time.Hour, 0, true},
		{0, 0, true},
		{-time.Second, time.Minute, true},
		{time.Minute, time.Minute, true},
		{0, -time.Hour, true},
		{time.Minute, -time.Hour, true},
	} {
		id := &session.Identity{Email: "a@example.com", Groups: "user", Auth: legacyCutoff.Add(tc.auth).Unix(), Iat: legacyCutoff.Add(tc.iat).Unix()}
		if got := legacyEnded(id, nil, 90*24*time.Hour, now); got != tc.ended {
			t.Errorf("auth %v, iat %v from the cutoff: ended = %v, want %v", tc.auth, tc.iat, got, tc.ended)
		}
	}
}

// An admin step later than now is not fresh, as a sign-in later than now is
// not recent (recentSignIn).
func TestAdminStepInTheFutureIsNotFresh(t *testing.T) {
	srv, _ := testServer(t)
	srv.cfg.TOTPEnabled = true
	now := srv.now()
	for _, tc := range []struct {
		step  time.Time
		fresh bool
	}{
		{now.Add(-time.Hour), true},
		{now, true},
		{now.Add(time.Second), false},
		{time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC), false},
	} {
		srv.now = func() time.Time { return now }
		id := &session.Identity{Email: "admin@example.com", Groups: "admin", TOTP: true, Auth: now.Add(-2 * time.Hour).Unix(), Step: tc.step.Unix()}
		if got := srv.adminStepFresh(id); got != tc.fresh {
			t.Errorf("step at %v (now %v): fresh = %v, want %v", tc.step, now, got, tc.fresh)
		}
	}
}

// A converted row never takes a lifetime longer than a genuine old cookie
// could hold, even where the cookie names none and the gateway's SESSION_TTL
// is now longer.
func TestConvertedOldCookieLifetimeIsCapped(t *testing.T) {
	srv, _ := testServerWith(t, func(c *config.Config) {
		c.SessionTTL, c.SessionRememberTTL, c.SessionMaxAge = 1000*time.Hour, 1000*time.Hour, 2000*time.Hour
	})
	now := beforeLegacyCutoff(srv)
	id := session.Identity{Email: "amy@example.com", Groups: "user", Auth: now.Add(-time.Hour).Unix(), Iat: now.Add(-time.Minute).Unix()}
	if _, ok := readWith(srv, legacyCookie(t, srv, id, now.Add(time.Hour))); !ok {
		t.Fatal("not converted")
	}
	if rows := srv.liveSessionsNow("amy@example.com", now); len(rows) != 1 || rows[0].TTL != legacyLongestTTL {
		t.Fatalf("rows = %+v, want the lifetime capped at %v", rows, legacyLongestTTL)
	}
}

// legacyForged on its own: a genuine staff cookie and a genuine card cookie
// pass, and each one-field change a forger could make is refused.
func TestLegacyForgedFields(t *testing.T) {
	iat := legacyCutoff.Add(-time.Hour).Unix()
	staff := session.Identity{Email: "a@example.com", Groups: "user", Auth: iat - 3600, Iat: iat, TTL: 24 * 3600}
	card := session.Identity{Email: "breakglass:W", Groups: "bg", Kind: session.KindBreakGlass, Card: 5, Auth: iat, Iat: iat, TTL: 12 * 3600}
	expOf := func(id session.Identity) time.Time { return time.Unix(id.Iat+id.TTL, 0) }
	for name, id := range map[string]session.Identity{"staff": staff, "card at 12h": card} {
		if legacyForged(&id, expOf(id)) {
			t.Errorf("%s: a genuine old cookie counts as forged", name)
		}
	}
	forged := map[string]session.Identity{}
	f := staff
	f.Auth = f.Iat + 1
	forged["signed in a second after its issue"] = f
	f = card
	f.TTL = 12*3600 + 1
	forged["a card session a second over 12h"] = f
	f = card
	f.TTL = 0
	forged["a card session with no lifetime"] = f
	for name, id := range forged {
		exp := expOf(id)
		if id.TTL == 0 {
			exp = time.Unix(id.Iat+3600, 0)
		}
		if !legacyForged(&id, exp) {
			t.Errorf("%s: not refused", name)
		}
	}
}
