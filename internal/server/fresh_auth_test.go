package server

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Ending sessions needs a recent sign-in (ASVS V7.5.2, fresh_auth.go).

// staleAfter is how far past the window a session is taken to be stale.
const staleAfter = passkeyFreshness + time.Minute

// testClock lets a test move the server's clock forward. It is set once,
// before any request, so the notices sent off the request read it safely.
func testClock(srv *Server) *atomic.Int64 {
	var off atomic.Int64
	srv.now = func() time.Time { return time.Now().Add(time.Duration(off.Load())) }
	return &off
}

func advance(off *atomic.Int64, d time.Duration) { off.Add(int64(d)) }

// The confirmations and the sign-in page that returns to them.
const (
	confirmOthersURL = "https://auth.example.com/sessions?confirm=others"
	deleteURL        = "https://auth.example.com/account/delete"
)

func confirmOneURL(id int64) string {
	return "https://auth.example.com/sessions?confirm=one&id=" + strconv.FormatInt(id, 10)
}

func reauthTo(dest, why string) string {
	return signInTo(dest) + "&why=" + why
}

func signInTo(dest string) string {
	return "https://auth.example.com/login?rd=" + url.QueryEscape(dest)
}

// signInTowards signs addr in with an emailed code on the way to rd, and
// returns the response to the code.
func signInTowards(t *testing.T, c *client, sender *captureSender, addr, rd string) *httptest.ResponseRecorder {
	t.Helper()
	sender.reset()
	c.postForm("/request", url.Values{"email": {addr}, "rd": {rd}})
	code := sender.code()
	if code == "" {
		t.Fatalf("no code for %s towards %s", addr, rd)
	}
	return c.postForm("/verify-code", url.Values{"code": {code}, "rd": {rd}})
}

// The window: an emailed code or a passkey within passkeyFreshness, or an
// administrator's admin step within it. Nothing else makes a session fresh.
func TestRecentSignInWindow(t *testing.T) {
	srv, _ := testServer(t)
	srv.cfg.TOTPEnabled = true
	now := time.Unix(1_000_000, 0)
	srv.now = func() time.Time { return now }
	w := int64(passkeyFreshness.Seconds())
	n := now.Unix()
	for _, c := range []struct {
		name string
		id   session.Identity
		want bool
	}{
		{"signed in now", session.Identity{Auth: n}, true},
		{"signed in at the edge of the window", session.Identity{Auth: n - w}, true},
		{"signed in just before the window", session.Identity{Auth: n - w - 1}, false},
		{"signed in with a passkey", session.Identity{Auth: n - 60, PK: 7}, true},
		{"a guest", session.Identity{Auth: n - 60, Kind: session.KindGuest}, true},
		{"a member", session.Identity{Auth: n - 60, Kind: session.KindMember}, true},
		{"an old sign-in with a recent admin step", session.Identity{Auth: n - 3600, TOTP: true, Step: n - 60}, true},
		{"an admin step at the edge of the window", session.Identity{Auth: n - 3600, TOTP: true, Step: n - w}, true},
		{"an admin step just before the window", session.Identity{Auth: n - 3600, TOTP: true, Step: n - w - 1}, false},
		{"a step time without the step", session.Identity{Auth: n - 3600, Step: n - 60}, false},
		{"a member's step time", session.Identity{Auth: n - 3600, Kind: session.KindMember, TOTP: true, Step: n - 60}, false},
		{"a guest's step time", session.Identity{Auth: n - 3600, Kind: session.KindGuest, TOTP: true, Step: n - 60}, false},
	} {
		if got := srv.recentSignIn(&c.id); got != c.want {
			t.Errorf("%s: recentSignIn = %v, want %v", c.name, got, c.want)
		}
	}
	// A time later than now, left by a clock that ran ahead, is not recent.
	for _, id := range []session.Identity{{Auth: n + 1}, {Auth: n + w}, {Auth: n - 3600, TOTP: true, Step: n + 1}} {
		if srv.recentSignIn(&id) {
			t.Errorf("%+v, in the future, counts as a recent sign-in", id)
		}
	}
	// A sign-in time of 0 or 1 is a session from before sign-in times were
	// recorded, never a recent one, even on a clock near the start of time.
	now = time.Unix(500, 0)
	for _, id := range []session.Identity{{Auth: 0}, {Auth: 1}, {Auth: 1, TOTP: true, Step: 1}} {
		if srv.recentSignIn(&id) {
			t.Errorf("%+v counts as a recent sign-in", id)
		}
	}
	if id := (session.Identity{Auth: 2}); !srv.recentSignIn(&id) {
		t.Error("a sign-in 498 seconds ago is not recent")
	}
	if id := (session.Identity{Auth: 1, TOTP: true, Step: 2}); !srv.recentSignIn(&id) {
		t.Error("an admin step 498 seconds ago is not recent")
	}
}

// A stale session's Your sessions sends each action through sign-in; its
// confirmations and posts are sent there too, having changed nothing. The
// sign-in, with the address already filled in, returns to the confirmation,
// and the action then goes ahead.
func TestEndingASessionNeedsARecentSignIn(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	clock := testClock(srv)
	anyGuard(t, srv)
	phone, laptop := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginOnPhone(t, phone, sender, "amy@example.com")
	loginAs(t, laptop, sender, "amy@example.com", nil)
	phoneID, before := sessionID(t, srv, phone), readSession(t, srv, laptop)
	csrf := adminCSRF(t, laptop, "/sessions?confirm=others")

	// Just inside the window, the confirmation is shown in place.
	advance(clock, passkeyFreshness-time.Minute)
	if rec := laptop.get("/sessions?confirm=others", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `action="/sessions/end-others"`) {
		t.Fatalf("a recent sign-in's confirmation = %d", rec.Code)
	}

	advance(clock, 2*time.Minute)
	page := laptop.get("/sessions", nil).Body.String()
	for _, want := range []string{reauthTo(confirmOneURL(phoneID), whySessions), reauthTo(confirmOthersURL, whySessions)} {
		if !strings.Contains(page, `href="`+html.EscapeString(want)+`"`) {
			t.Errorf("a stale Your sessions does not link through sign-in to %s", want)
		}
	}
	if !strings.Contains(page, `href="/logout"`) {
		t.Error("a stale Your sessions has lost its sign-out link")
	}
	for q, want := range map[string]string{
		"/sessions?confirm=one&id=" + strconv.FormatInt(phoneID, 10):  reauthTo(confirmOneURL(phoneID), whySessions),
		"/sessions?confirm=one&id=x" + strconv.FormatInt(phoneID, 10): reauthTo(confirmOneURL(0), whySessions),
		"/sessions?confirm=others":                                    reauthTo(confirmOthersURL, whySessions),
	} {
		if rec := laptop.get(q, nil); rec.Code != http.StatusFound || rec.Header().Get("Location") != want {
			t.Errorf("stale %s = %d to %q, want %q", q, rec.Code, rec.Header().Get("Location"), want)
		}
	}
	rec := laptop.postForm("/sessions/end-one", url.Values{"csrf": {csrf}, "id": {strconv.FormatInt(phoneID, 10)}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != reauthTo(confirmOneURL(phoneID), whySessions) {
		t.Errorf("stale sign out one = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = laptop.postForm("/sessions/end-others", url.Values{"csrf": {csrf}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != reauthTo(confirmOthersURL, whySessions) {
		t.Errorf("stale sign out every other device = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if verifyAny(t, srv, phone).Code != http.StatusOK || readSession(t, srv, laptop).SID != before.SID {
		t.Fatal("a stale session ended or replaced a session")
	}
	if ev := authEvents(t, srv, "amy@example.com"); ev[store.AuthEventSessionEnd] != 0 || ev[store.AuthEventSessionsEndOthers] != 0 {
		t.Errorf("a refused post was audited: %v", ev)
	}

	// The sign-in page has the address filled in, and returns to the
	// confirmation.
	login := laptop.get(strings.TrimPrefix(reauthTo(confirmOneURL(phoneID), whySessions), "https://auth.example.com"), nil).Body.String()
	if !strings.Contains(login, `value="amy@example.com"`) {
		t.Error("the sign-in page does not fill in the address of the session it renews")
	}
	if !strings.Contains(login, reauthNotices[whySessions]) {
		t.Error("the sign-in page does not say why the person was sent there")
	}
	back := signInTowards(t, laptop, sender, "amy@example.com", confirmOneURL(phoneID))
	if back.Code != http.StatusFound || back.Header().Get("Location") != confirmOneURL(phoneID) {
		t.Fatalf("re-sign-in = %d to %q, want the confirmation", back.Code, back.Header().Get("Location"))
	}
	csrf = adminCSRF(t, laptop, "/sessions?confirm=one&id="+strconv.FormatInt(phoneID, 10))
	if rec := laptop.postForm("/sessions/end-one", url.Values{"csrf": {csrf}, "id": {strconv.FormatInt(phoneID, 10)}}); rec.Code != http.StatusFound || rec.Header().Get("Location") != ownSessionsPath {
		t.Fatalf("sign out one after signing in again = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if verifyAny(t, srv, phone).Code != http.StatusFound {
		t.Error("the session was not signed out after signing in again")
	}
}

// Sign out on every device needs a recent sign-in. Without one, the press
// signs out this browser alone, as "Sign out" does, and the sign-in page
// returns to the sign-out page, where every device can be chosen once signed
// in again. Signing out this browser alone needs nothing more.
func TestSignOutEverywhereNeedsARecentSignIn(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	clock := testClock(srv)
	anyGuard(t, srv)
	phone, laptop, desk := newClient(t, srv.Handler()), newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginOnPhone(t, phone, sender, "amy@example.com")
	loginAs(t, laptop, sender, "amy@example.com", nil)
	loginAs(t, desk, sender, "amy@example.com", nil)
	advance(clock, staleAfter)

	back := "https://auth.example.com/logout?rd=" + url.QueryEscape(closedHostRD)
	if !strings.Contains(laptop.get("/logout?rd="+url.QueryEscape(closedHostRD), nil).Body.String(), `name="everywhere"`) {
		t.Error("a stale sign-out page has no Sign out on every device button")
	}
	rec := laptop.postForm("/logout", url.Values{"everywhere": {"1"}, "rd": {closedHostRD}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != reauthTo(back, whyEverywhere) {
		t.Errorf("stale sign out on every device = %d to %q, want the sign-in page returning to %s", rec.Code, rec.Header().Get("Location"), back)
	}
	if verifyAny(t, srv, phone).Code != http.StatusOK || verifyAny(t, srv, desk).Code != http.StatusOK || liveCount(srv, "amy@example.com") != 2 {
		t.Fatal("a stale sign out on every device did not end exactly this browser's session")
	}
	if authEvents(t, srv, "amy@example.com")[store.AuthEventSessionsEnd] != 0 {
		t.Error("a stale sign out on every device was audited as one")
	}
	// The sign-in page does not show the signed-out person's address.
	if strings.Contains(laptop.get("/login?rd="+url.QueryEscape(back), nil).Body.String(), `value="amy@example.com"`) {
		t.Error("the sign-in page after a stale press shows the address")
	}

	// Signing out this browser alone needs no recent sign-in.
	if rec := desk.postForm("/logout", url.Values{}); rec.Code != http.StatusFound || strings.Contains(rec.Header().Get("Location"), "rd=") {
		t.Errorf("stale sign-out = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if liveCount(srv, "amy@example.com") != 1 {
		t.Fatal("a stale sign-out of this browser did not end exactly its session")
	}

	// After signing in again, the sign-out page's button ends every session.
	if rec := signInTowards(t, laptop, sender, "amy@example.com", back); rec.Header().Get("Location") != back {
		t.Fatalf("re-sign-in went to %q, want %q", rec.Header().Get("Location"), back)
	}
	laptop.postForm("/logout", url.Values{"everywhere": {"1"}, "rd": {closedHostRD}})
	if n := liveCount(srv, "amy@example.com"); n != 0 {
		t.Errorf("%d sessions left after signing out on every device", n)
	}
}

// A stale press of Sign out on every device signs this browser out exactly
// as "Sign out" does: the session is gone from memory and the database, the
// cookie is cleared and the sign-out mark set. If the session cannot be
// ended, the person is told so and keeps the cookie (G61), and is not sent
// to the sign-in page.
func TestStaleSignOutEverywhereSignsOutThisBrowser(t *testing.T) {
	srv, sender := testServer(t)
	clock := testClock(srv)
	c, other := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	loginAs(t, other, sender, "amy@example.com", nil)
	ck := c.cookies[session.SessionCookie]
	advance(clock, staleAfter)
	fs := &deleteFailStore{Store: srv.store}
	srv.store = fs

	fs.fail.Store(true)
	rec := c.postForm("/logout", url.Values{"everywhere": {"1"}})
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Location") != "" || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("a failed stale press = %d to %q, cookies %q; want 503, the cookie kept", rec.Code, rec.Header().Get("Location"), rec.Header().Values("Set-Cookie"))
	}
	if liveCount(srv, "amy@example.com") != 2 {
		t.Fatal("a failed stale press ended a session")
	}

	fs.fail.Store(false)
	rec = c.postForm("/logout", url.Values{"everywhere": {"1"}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != reauthTo("https://auth.example.com/logout", whyEverywhere) {
		t.Errorf("a stale press = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	var cleared, marked bool
	for _, line := range rec.Header().Values("Set-Cookie") {
		cleared = cleared || strings.HasPrefix(line, session.SessionCookie+"=;")
		marked = marked || strings.HasPrefix(line, "vps_signed_out=")
	}
	if !cleared || !marked {
		t.Errorf("a stale press: cookie cleared %v, sign-out mark %v", cleared, marked)
	}
	if _, ok := readWith(srv, ck); ok {
		t.Error("this browser's session still reads after a stale press")
	}
	if n, m := liveCount(srv, "amy@example.com"), storedSessions(t, srv, "amy@example.com"); n != 1 || m != 1 {
		t.Errorf("after a stale press: %d in memory, %d stored; want only the other browser's", n, m)
	}
}

// A stale request ends nothing, and so emails nothing.
func TestStaleRequestsSendNoEmail(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := guestServer(t)
	clock := testClock(srv)
	anyGuard(t, srv)
	phone, laptop := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginOnPhone(t, phone, sender, "amy@example.com")
	loginAs(t, laptop, sender, "amy@example.com", nil)
	csrf := adminCSRF(t, laptop, "/sessions?confirm=others")
	g := newClient(t, srv.Handler())
	loginGuest(t, g, sender, strangerAddr)
	gcsrf := adminCSRF(t, g, accountDeletePath)
	advance(clock, staleAfter)
	sender.reset()
	sender.mu.Lock()
	sender.notices = nil
	sender.mu.Unlock()

	laptop.postForm("/sessions/end-one", url.Values{"csrf": {csrf}, "id": {strconv.FormatInt(sessionID(t, srv, phone), 10)}})
	laptop.postForm("/sessions/end-others", url.Values{"csrf": {csrf}})
	g.postForm(accountDeletePath, url.Values{"csrf": {gcsrf}})
	laptop.postForm("/logout", url.Values{"everywhere": {"1"}})
	time.Sleep(300 * time.Millisecond) // notices are sent off the request
	sender.mu.Lock()
	n := len(sender.notices)
	sender.mu.Unlock()
	if n != 0 || !noEmailSent(sender) {
		t.Errorf("stale requests sent %d notices", n)
	}
}

// A guest's deletion of their account needs a recent sign-in, and the
// guest's sign-in returns to the deletion page, where DEFAULT_REDIRECT is
// closed to guests.
func TestDeletingAGuestAccountNeedsARecentSignIn(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := guestServer(t)
	clock := testClock(srv)
	g := newClient(t, srv.Handler())
	loginGuest(t, g, sender, strangerAddr)
	csrf := adminCSRF(t, g, accountDeletePath)
	advance(clock, staleAfter)

	if !strings.Contains(g.get("/sessions", nil).Body.String(), `href="`+html.EscapeString(reauthTo(deleteURL, whyDelete))+`"`) {
		t.Error("a stale guest's Your sessions does not send Delete your account through sign-in")
	}
	if rec := g.get(accountDeletePath, nil); rec.Code != http.StatusFound || rec.Header().Get("Location") != reauthTo(deleteURL, whyDelete) {
		t.Errorf("stale deletion page = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := g.postForm(accountDeletePath, url.Values{"csrf": {csrf}}); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != reauthTo(deleteURL, whyDelete) {
		t.Errorf("stale deletion = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if liveCount(srv, strangerAddr) != 1 || authEvents(t, srv, strangerAddr)[store.AuthEventAccountDelete] != 0 {
		t.Fatal("a stale guest deleted their account")
	}
	if !strings.Contains(g.get(strings.TrimPrefix(reauthTo(deleteURL, whyDelete), "https://auth.example.com"), nil).Body.String(), reauthNotices[whyDelete]) {
		t.Error("the sign-in page does not say why the guest was sent there")
	}
	if rec := signInTowards(t, g, sender, strangerAddr, deleteURL); rec.Header().Get("Location") != deleteURL {
		t.Fatalf("the guest's re-sign-in went to %q", rec.Header().Get("Location"))
	}
	csrf = adminCSRF(t, g, accountDeletePath)
	g.postForm(accountDeletePath, url.Values{"csrf": {csrf}})
	if liveCount(srv, strangerAddr) != 0 || authEvents(t, srv, strangerAddr)[store.AuthEventAccountDelete] != 1 {
		t.Error("the account was not deleted after signing in again")
	}
}

// The round trip works for staff, an administrator, a member and a guest on
// each shape of server: staff by domain group with DEFAULT_REDIRECT on an
// app closed to guests, the apex as DEFAULT_REDIRECT, and an app open to
// anyone as DEFAULT_REDIRECT. Each returns to the confirmation as the same
// kind of person.
func TestSignInAgainReturnsEachKindOfPerson(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	type person struct{ addr, via, kind string }
	shapes := map[string]struct {
		make   func(t *testing.T) (*Server, *captureSender)
		people []person
	}{
		"guests on one app": {
			make: func(t *testing.T) (*Server, *captureSender) {
				srv, sender := guestServer(t)
				testGuardApp(t, srv, "closed")
				mustAssign(t, srv, store.RoleAssignment{App: "closed", Role: "user", Kind: store.AssignPerson, Ref: "p@elsewhere.org", How: store.AssignedByAdmin})
				return srv, sender
			},
			people: []person{
				{"amy@example.com", "", ""},
				{"admin@example.com", "", ""},
				{"p@elsewhere.org", "", session.KindMember},
				{strangerAddr, openHostRD, session.KindGuest},
			},
		},
		"apex default": {
			make: func(t *testing.T) (*Server, *captureSender) {
				srv, sender := domainGroupServer(t, time.Now().Add(-time.Hour))
				mustAssign(t, srv, store.RoleAssignment{App: "home", Role: "user", Kind: store.AssignPerson, Ref: "p@elsewhere.org", How: store.AssignedByAdmin})
				return srv, sender
			},
			people: []person{
				{"amy@example.com", "", ""},
				{"p@elsewhere.org", "", session.KindMember},
				{strangerAddr, "https://enquiries.example.com/", session.KindGuest},
			},
		},
		"open to anyone": {
			make: func(t *testing.T) (*Server, *captureSender) {
				return guestOnlyServer(t, time.Now().Add(-time.Hour))
			},
			people: []person{
				{"owner@example.net", "", session.KindMember},
				{strangerAddr, "", session.KindGuest},
			},
		},
	}
	for name, shape := range shapes {
		t.Run(name, func(t *testing.T) {
			srv, sender := shape.make(t)
			clock := testClock(srv)
			for _, p := range shape.people {
				c, other := newClient(t, srv.Handler()), newClient(t, srv.Handler())
				for _, b := range []*client{c, other} {
					if rec := signInTowards(t, b, sender, p.addr, p.via); rec.Code != http.StatusFound {
						t.Fatalf("%s signing in = %d", p.addr, rec.Code)
					}
				}
				if id := sessionOf(t, srv, c); id.Kind != p.kind {
					t.Fatalf("%s signed in as kind %q, want %q", p.addr, id.Kind, p.kind)
				}
				advance(clock, staleAfter)
				rec := c.get("/sessions?confirm=others", nil)
				if rec.Header().Get("Location") != reauthTo(confirmOthersURL, whySessions) {
					t.Fatalf("%s: stale confirmation = %d to %q", p.addr, rec.Code, rec.Header().Get("Location"))
				}
				back := signInTowards(t, c, sender, p.addr, confirmOthersURL)
				if back.Code != http.StatusFound || back.Header().Get("Location") != confirmOthersURL {
					t.Fatalf("%s: re-sign-in = %d to %q", p.addr, back.Code, back.Header().Get("Location"))
				}
				if id := sessionOf(t, srv, c); id.Kind != p.kind {
					t.Errorf("%s came back as kind %q, want %q", p.addr, id.Kind, p.kind)
				}
				csrf := adminCSRF(t, c, "/sessions?confirm=others")
				c.postForm("/sessions/end-others", url.Values{"csrf": {csrf}})
				if n := liveCount(srv, p.addr); n != 1 {
					t.Errorf("%s: %d sessions after signing out every other device, want 1", p.addr, n)
				}
			}
		})
	}
}

// A sign-in towards one of the gateway's pages a guest is sent to is open to
// guests while any app gives guests a role, whatever DEFAULT_REDIRECT is and
// whether or not the browser holds a session; a bare visit and any other
// destination are decided as before. Staff and members keep their kind. Once no app
// gives guests a role, a stranger is sent a decoy, and its answer is the
// same as a real code's.
func TestGatewayPagesAreOpenWhileGuestsHoldARole(t *testing.T) {
	standardOnly(t)               // passkeys are closed in the demonstration build
	srv, sender := guestServer(t) // DEFAULT_REDIRECT is closed to guests
	testGuardApp(t, srv, "closed")
	mustAssign(t, srv, store.RoleAssignment{App: "closed", Role: "user", Kind: store.AssignPerson, Ref: "p@elsewhere.org", How: store.AssignedByAdmin})
	logoutURL := "https://auth.example.com/logout?rd=" + url.QueryEscape(closedHostRD)
	for _, rd := range []string{confirmOthersURL, logoutURL, deleteURL, "https://auth.example.com/passkeys"} {
		if !requestCodeAt(t, srv, sender, newClient(t, srv.Handler()), strangerAddr, rd) {
			t.Errorf("a signed-out stranger was sent no code towards %q", rd)
		}
	}
	// A bare visit, another page on the auth host and an app closed to
	// guests are decided by DEFAULT_REDIRECT or the app's host, as before.
	for _, rd := range []string{"", "https://auth.example.com/welcome", closedHostRD} {
		if requestCodeAt(t, srv, sender, newClient(t, srv.Handler()), strangerAddr, rd) {
			t.Errorf("a stranger was sent a code towards %q", rd)
		}
	}
	// Send a new code decides alike.
	c := newClient(t, srv.Handler())
	requestCodeAt(t, srv, sender, c, strangerAddr, confirmOthersURL)
	sender.reset()
	c.postForm("/resend-code", url.Values{})
	if sender.code() == "" {
		t.Error("Send a new code sent no code towards Your sessions")
	}
	// Staff, an administrator and a member keep their kind.
	for addr, kind := range map[string]string{"amy@example.com": "", "admin@example.com": "", "p@elsewhere.org": session.KindMember, strangerAddr: session.KindGuest} {
		p := newClient(t, srv.Handler())
		if rec := signInTowards(t, p, sender, addr, confirmOthersURL); rec.Header().Get("Location") != confirmOthersURL {
			t.Fatalf("%s towards Your sessions went to %q", addr, rec.Header().Get("Location"))
		}
		if id := sessionOf(t, srv, p); id.Kind != kind {
			t.Errorf("%s signed in towards Your sessions as kind %q, want %q", addr, id.Kind, kind)
		}
	}
	// A guest's own sign-in page suggests no staff domain and fills in the
	// address; a signed-out visit still suggests the staff domain, and a
	// sign-in towards an app is not filled in.
	g := newClient(t, srv.Handler())
	loginGuest(t, g, sender, strangerAddr)
	login := g.get("/login?rd="+url.QueryEscape(confirmOthersURL), nil).Body.String()
	if strings.Contains(login, "This page is for") || !strings.Contains(login, `value="`+strangerAddr+`"`) {
		t.Error("the guest's sign-in page suggests a staff domain, or lacks the address")
	}
	if strings.Contains(g.get("/login?rd="+url.QueryEscape(closedHostRD), nil).Body.String(), `value="`+strangerAddr+`"`) {
		t.Error("a sign-in towards an app is filled in with the session's address")
	}
	if !strings.Contains(newClient(t, srv.Handler()).get("/login?rd="+url.QueryEscape(confirmOthersURL), nil).Body.String(), "This page is for") {
		t.Error("a signed-out visit no longer suggests the staff domain")
	}

	// Once no app gives guests a role, a stranger is sent a decoy, from any
	// browser, and the answer is the same as a member of staff's real code.
	noGuestsAnywhere(t, srv)
	for name, b := range map[string]*client{"signed out": newClient(t, srv.Handler()), "the guest's own": g} {
		if requestCodeAt(t, srv, sender, b, strangerAddr, confirmOthersURL) {
			t.Errorf("%s browser: a stranger was sent a code with no app giving guests a role", name)
		}
	}
	answer := func(addr string) (int, string, int, string) {
		b := newClient(t, srv.Handler())
		req := b.postForm("/request", url.Values{"email": {addr}, "rd": {confirmOthersURL}})
		wrong := b.postForm("/verify-code", url.Values{"code": {"000001"}, "rd": {confirmOthersURL}})
		return req.Code, strings.ReplaceAll(req.Body.String(), addr, "ADDR"), wrong.Code, strings.ReplaceAll(wrong.Body.String(), addr, "ADDR")
	}
	rc1, rb1, wc1, wb1 := answer("nobody@gmail.com")
	rc2, rb2, wc2, wb2 := answer("bob@example.com")
	if rc1 != rc2 || wc1 != wc2 || rb1 != rb2 || wb1 != wb2 {
		t.Errorf("a decoy is told apart from a real code: request %d/%d, wrong code %d/%d", rc1, rc2, wc1, wc2)
	}
}

// A stale guest's Sign out on every device signs this browser out, and the
// guest, now with no session, still gets a code where DEFAULT_REDIRECT is
// closed to guests, comes back to the sign-out page and signs out everywhere.
func TestStaleGuestSignsOutEverywhere(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := guestServer(t)
	clock := testClock(srv)
	g, g2 := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginGuest(t, g, sender, strangerAddr)
	loginGuest(t, g2, sender, strangerAddr)
	advance(clock, staleAfter)
	back := "https://auth.example.com/logout"
	if rec := g.postForm("/logout", url.Values{"everywhere": {"1"}}); rec.Header().Get("Location") != reauthTo(back, whyEverywhere) {
		t.Fatalf("a stale guest's press went to %q", rec.Header().Get("Location"))
	}
	if g.cookies[session.SessionCookie] != nil || liveCount(srv, strangerAddr) != 1 {
		t.Fatal("a stale guest's press did not sign out exactly this browser")
	}
	if !strings.Contains(g.get(strings.TrimPrefix(reauthTo(back, whyEverywhere), "https://auth.example.com"), nil).Body.String(), reauthNotices[whyEverywhere]) {
		t.Error("the sign-in page does not say why the guest was sent there")
	}
	if !requestCodeAt(t, srv, sender, g, strangerAddr, back) {
		t.Fatal("the signed-out guest was sent no code towards the sign-out page")
	}
	rec := g.postForm("/verify-code", url.Values{"code": {sender.code()}, "rd": {back}})
	if rec.Header().Get("Location") != back {
		t.Fatalf("the guest's sign-in went to %q, want the sign-out page", rec.Header().Get("Location"))
	}
	if id := sessionOf(t, srv, g); id.Kind != session.KindGuest {
		t.Errorf("the guest came back as kind %q", id.Kind)
	}
	if !strings.Contains(g.get("/logout", nil).Body.String(), `name="everywhere"`) {
		t.Fatal("the sign-out page offers no Sign out on every device")
	}
	g.postForm("/logout", url.Values{"everywhere": {"1"}})
	if n := liveCount(srv, strangerAddr); n != 0 {
		t.Errorf("%d guest sessions left after signing out on every device", n)
	}
}

// A guest's passkey signs them in again towards Your sessions, where
// DEFAULT_REDIRECT is closed to guests, and a passkey sign-in is recent.
func TestGuestPasskeySignsInAgain(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := guestServerWith(t, func(c *config.Config) { c.PasskeysEnabled = true })
	clock := testClock(srv)
	g, other := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginGuest(t, g, sender, strangerAddr)
	loginGuest(t, other, sender, strangerAddr)
	a := passkeytest.New()
	if rec := register(t, g, a, g.get("/passkeys", phone).Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("guest passkey registration = %d", rec.Code)
	}
	advance(clock, staleAfter)
	page := g.get("/login?rd="+url.QueryEscape(confirmOthersURL), phone).Body.String()
	as := a.SignIn(pkRPID, pkOrigin, attr(t, page, "challenge"))
	rec := g.postWith("/passkey/login", url.Values{
		"id": {enc(as.CredentialID)}, "clientDataJSON": {enc(as.ClientDataJSON)}, "authenticatorData": {enc(as.AuthenticatorData)},
		"signature": {enc(as.Signature)}, "userHandle": {enc(as.UserHandle)}, "rd": {confirmOthersURL},
	}, phone)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != confirmOthersURL {
		t.Fatalf("guest passkey re-sign-in = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if id := sessionOf(t, srv, g); id.Kind != session.KindGuest || id.PK == 0 {
		t.Fatalf("passkey re-sign-in made kind %q pk %d", id.Kind, id.PK)
	}
	csrf := adminCSRF(t, g, "/sessions?confirm=others")
	g.postForm("/sessions/end-others", url.Values{"csrf": {csrf}})
	if liveCount(srv, strangerAddr) != 1 {
		t.Error("a passkey sign-in did not let the guest sign out every other device")
	}
}

// A card's session has none of these actions: it has no Your sessions, its
// sign-in page is not filled in, and its sign-out signs out only itself,
// whatever it posts, without being sent to sign in.
func TestCardSessionSignsOutAsBefore(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _ := testServer(t)
	clock := testClock(srv)
	srv.store.CreateGroup(context.Background(), "warehouse", "")
	token := mintCode(t, srv, "Warehouse", "warehouse")
	card, card2 := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	card.scan(token)
	card2.scan(token)
	advance(clock, staleAfter)
	if rec := card.get("/sessions?confirm=others", nil); rec.Header().Get("Location") != signInTo("https://auth.example.com/sessions") {
		t.Errorf("a card's Your sessions = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if strings.Contains(card.get("/login?rd="+url.QueryEscape(confirmOthersURL), nil).Body.String(), `value="breakglass:`) {
		t.Error("a card's label was filled in as an address")
	}
	if page := card.get("/logout", nil).Body.String(); strings.Contains(page, "/login?rd=") || strings.Contains(page, `name="everywhere"`) {
		t.Error("a card's sign-out page offers Sign out on every device")
	}
	if rec := card.postForm("/logout", url.Values{"everywhere": {"1"}}); rec.Code != http.StatusFound || strings.Contains(rec.Header().Get("Location"), "rd=") {
		t.Errorf("a card's sign-out = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if liveCount(srv, "breakglass:Warehouse") != 1 {
		t.Error("a card's sign-out did not end exactly its own session")
	}
}

// Nothing the browser sends makes a session fresher: not a form field, not
// the new token that signing out on every other device gives, not renewal,
// and not an old-format cookie claiming a recent sign-in that it cannot sign.
func TestFreshnessCannotBeClaimed(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	clock := testClock(srv)
	anyGuard(t, srv)
	phone, laptop := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginOnPhone(t, phone, sender, "amy@example.com")
	loginAs(t, laptop, sender, "amy@example.com", nil)

	// Signing out every other device at minute 14 gives the laptop a new
	// token but keeps its sign-in time.
	advance(clock, passkeyFreshness-time.Minute)
	before := readSession(t, srv, laptop)
	laptop.postForm("/sessions/end-others", url.Values{"csrf": {adminCSRF(t, laptop, "/sessions?confirm=others")}})
	if readSession(t, srv, laptop).SID == before.SID {
		t.Fatal("signing out every other device gave no new token")
	}
	laptop.get("/sessions", nil) // shows, and clears, the notice
	loginOnPhone(t, phone, sender, "amy@example.com")
	phoneID := sessionID(t, srv, phone)
	lcsrf := adminCSRF(t, laptop, "/sessions?confirm=others")
	advance(clock, 2*time.Minute)
	forged := url.Values{"csrf": {lcsrf}, "id": {strconv.FormatInt(phoneID, 10)}, "auth": {strconv.FormatInt(srv.now().Unix(), 10)}, "fresh": {"1"}, "step": {"1"}}
	if rec := laptop.postForm("/sessions/end-one", forged); rec.Code != http.StatusSeeOther {
		t.Errorf("a post claiming a recent sign-in = %d", rec.Code)
	}
	if verifyAny(t, srv, phone).Code != http.StatusOK {
		t.Fatal("a session carried over to a new token was taken as recent")
	}

	// Renewal keeps the sign-in time.
	advance(clock, srv.cfg.SessionRenew)
	verifyAny(t, srv, laptop)
	if rec := laptop.get("/sessions?confirm=others", nil); rec.Header().Get("Location") != reauthTo(confirmOthersURL, whySessions) {
		t.Errorf("a renewed session = %d to %q", rec.Code, rec.Header().Get("Location"))
	}

	// An old-format cookie keeps the sign-in time it was signed with, and one
	// altered to claim a recent sign-in is no session at all. Old cookies
	// were issued only before legacyCutoff, so the clock goes back there.
	advance(clock, legacyCutoff.Add(-time.Hour).Sub(srv.now()))
	now := srv.now()
	old := session.Identity{Email: "amy@example.com", Groups: "user", Iat: now.Add(-time.Minute).Unix(), Auth: now.Add(-time.Hour).Unix(), TTL: 3600}
	c := clientWith(t, srv, legacyCookie(t, srv, old, time.Unix(old.Iat+old.TTL, 0)))
	if rec := c.get("/sessions?confirm=others", nil); rec.Header().Get("Location") != reauthTo(confirmOthersURL, whySessions) {
		t.Errorf("an old cookie an hour from its sign-in = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	recent := old
	recent.Auth = now.Unix()
	ck := legacyCookie(t, srv, recent, time.Unix(recent.Iat+recent.TTL, 0))
	ck.Value = ck.Value[:len(ck.Value)-2] + flip(ck.Value[len(ck.Value)-2:])
	if rec := clientWith(t, srv, ck).get("/sessions?confirm=others", nil); rec.Header().Get("Location") != signInTo("https://auth.example.com/sessions") {
		t.Errorf("an altered old cookie = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
}

// flip changes every character of s.
func flip(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
	}
	return string(b)
}

// The sign-in page ticks "Keep me signed in" for a session that was kept, so
// signing in again does not shorten it, and for no other.
func TestSignInAgainKeepsTheRememberedLifetime(t *testing.T) {
	// Standard build only: the demonstration build serves its own /login page.
	standardOnly(t)
	srv, sender := testServerWith(t, func(c *config.Config) { c.SessionRememberTTL = 30 * 24 * time.Hour })
	kept, short := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, kept, sender, "amy@example.com", url.Values{"remember": {"1"}})
	loginAs(t, short, sender, "bob@example.com", nil)
	ticked := regexp.MustCompile(`name="remember" value="1"\s+checked`)
	for c, want := range map[*client]bool{kept: true, short: false} {
		if got := ticked.MatchString(c.get("/login?rd="+url.QueryEscape(confirmOthersURL), nil).Body.String()); got != want {
			t.Errorf("Keep me signed in ticked = %v, want %v", got, want)
		}
	}
}

// The sign-in page says why the person was sent there, by a fixed code: one
// of the owner's three lines, or nothing for any other code.
func TestSignInPageSaysWhy(t *testing.T) {
	// Standard build only: the demonstration build serves its own /login page.
	standardOnly(t)
	srv, _ := testServer(t)
	c := newClient(t, srv.Handler())
	rd := "&rd=" + url.QueryEscape(confirmOthersURL)
	lines := map[string]string{
		"sessions":   "Because you signed in more than 15 minutes ago, please sign in again before you sign out your other sessions.",
		"everywhere": "Because you signed in more than 15 minutes ago, please sign in again before you sign out on every device.",
		"delete":     "Because you signed in more than 15 minutes ago, please sign in again before you delete your account.",
	}
	for why, want := range lines {
		body := c.get("/login?why="+why+rd, nil).Body.String()
		if !strings.Contains(body, `<p class="sub notice" role="status">`+want+`</p>`) {
			t.Errorf("why=%s does not show %q", why, want)
		}
		for other, line := range lines {
			if other != why && strings.Contains(body, line) {
				t.Errorf("why=%s also shows the line for %s", why, other)
			}
		}
	}
	for _, why := range []string{"", "Sessions", "other", "%3Cb%3Ehello%3C%2Fb%3E", "sessions%20"} {
		body := c.get("/login?why="+why+rd, nil).Body.String()
		if strings.Contains(body, "Because you signed in") || strings.Contains(body, `role="status">`) || strings.Contains(body, "hello") {
			t.Errorf("why=%q shows a line", why)
		}
	}
}
