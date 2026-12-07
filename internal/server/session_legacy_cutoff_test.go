package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// legacyRemoval is when the conversion of old-format cookies is to be
// removed. It must fall after legacyCutoff plus the longest SESSION_MAX_AGE
// on a live server (90 days), since until then a genuine old cookie
// can still be within its cap.
var legacyRemoval = time.Date(2027, time.March, 1, 0, 0, 0, 0, time.UTC)

// A reminder: after 1 March 2027 this test fails until the conversion is
// removed. Remove session_legacy.go, session.ReadLegacySession and
// EncodeLegacySession, the old-cookie branch of resolveSession, the cutoff
// writes in endSessions and the session_cutoffs rows other than groupsKey,
// and the tests of the conversion; rows G1 and G38 say what goes. Before
// then, if a live server's SESSION_MAX_AGE grows past 90 days, check that
// legacyCutoff plus it still falls before the date, or move the date.
func TestOldCookieConversionIsRemovedAfter1March2027(t *testing.T) {
	const longestMaxAge = 90 * 24 * time.Hour // the longest cap on a live server
	// The last gateway to stop issuing old cookies first deployed a build
	// with the sessions table on 28 November 2026 at 11:42 UTC (see
	// legacyCutoff); the cutoff keeps two days' margin after it.
	lastIssued := time.Date(2026, time.November, 28, 11, 42, 0, 0, time.UTC)
	if legacyCutoff.Before(lastIssued.Add(48 * time.Hour)) {
		t.Fatalf("legacyCutoff %v leaves less than two days after the last server stopped issuing old cookies (%v), and would sign people out", legacyCutoff, lastIssued)
	}
	if end := legacyCutoff.Add(longestMaxAge); !end.Before(legacyRemoval) {
		t.Fatalf("an old cookie can still be honoured until %v, after the removal date %v; move the date", end, legacyRemoval)
	}
	if time.Now().After(legacyRemoval) {
		t.Fatal("the conversion of old-format session cookies was to be removed after 1 March 2027; see the comment on this test")
	}
}

// An old cookie claiming a sign-in or issue time at or after legacyCutoff can
// only have been signed by someone holding SESSION_SECRET, since every server
// had stopped issuing old cookies by then. It is refused, admin step and all,
// and leaves no session. A genuine one from before the cutoff still converts
// after it, so nobody is signed out, and SESSION_MAX_AGE still ends it.
func TestForgedOldCookieAfterTheCutoffIsRefused(t *testing.T) {
	srv, _ := testServerWith(t, func(c *config.Config) { c.SessionMaxAge = 90 * 24 * time.Hour })
	now := legacyCutoff.Add(time.Hour)
	srv.now = func() time.Time { return now }
	guard := anyGuard(t, srv)
	at := func(d time.Duration) int64 { return legacyCutoff.Add(d).Unix() }
	admin := func(email string, auth, iat int64) *client {
		id := session.Identity{Email: email, Groups: "admin", TOTP: true, Step: iat, Auth: auth, Iat: iat, TTL: 3600}
		return clientWith(t, srv, legacyCookie(t, srv, id, now.Add(time.Hour)))
	}

	forged := map[string]*client{
		"signed in at the cutoff":                admin("admin@example.com", at(0), at(0)),
		"signed in after the cutoff":             admin("admin@example.com", at(time.Minute), at(time.Minute)),
		"signed in before, issued at the cutoff": admin("admin@example.com", at(-time.Hour), at(0)),
		"signed in before, issued after":         admin("admin@example.com", at(-time.Hour), at(30*time.Minute)),
		"signed in at the cutoff, issued before": admin("admin@example.com", at(0), at(-time.Hour)),
		"signed in after, issued before":         admin("admin@example.com", at(time.Hour), at(-time.Hour)),
		"a member signed in after the cutoff":    clientWith(t, srv, legacyCookie(t, srv, session.Identity{Email: "m@stranger.org", Groups: "user", Kind: session.KindMember, Auth: at(time.Second), Iat: at(time.Second)}, now.Add(time.Hour))),
		"a break-glass grant after the cutoff":   clientWith(t, srv, legacyCookie(t, srv, session.Identity{Email: "breakglass:W", Groups: "bg", Kind: session.KindBreakGlass, Card: 5, Auth: at(time.Second), Iat: at(time.Second), TTL: 900}, now.Add(10*time.Minute))),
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

	// A genuine cookie, issued a second before the cutoff, converts after it.
	genuine := admin("admin@example.com", at(-2*time.Hour), at(-time.Second))
	if rec := genuine.get("/verify", guard); rec.Code != http.StatusOK {
		t.Fatalf("a genuine old cookie from before the cutoff was refused: %d", rec.Code)
	}
	if rows := srv.liveSessionsNow("admin@example.com", srv.now()); len(rows) != 1 || rows[0].SignedIn.Unix() != at(-2*time.Hour) {
		t.Fatalf("converted rows = %+v", rows)
	}

	// SESSION_MAX_AGE still ends an old cookie claiming a sign-in before the
	// cutoff: within it the cookie converts, past it the cookie is refused.
	late := func(email string, now time.Time) *client {
		srv.now = func() time.Time { return now }
		id := session.Identity{Email: email, Groups: "user", Auth: at(-time.Second), Iat: at(-time.Second), TTL: int64((100 * 24 * time.Hour).Seconds())}
		return clientWith(t, srv, legacyCookie(t, srv, id, now.Add(time.Hour)))
	}
	if rec := late("within@example.com", legacyCutoff.Add(90*24*time.Hour-time.Hour)).get("/verify", guard); rec.Code != http.StatusOK {
		t.Errorf("an old cookie within SESSION_MAX_AGE was refused: %d", rec.Code)
	}
	if rec := late("past@example.com", legacyCutoff.Add(90*24*time.Hour+time.Hour)).get("/verify", guard); rec.Code != http.StatusFound {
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
