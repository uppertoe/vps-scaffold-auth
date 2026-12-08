package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

const deleteGuest = "stranger@elsewhere.org"

// guestAccount signs the guest in on two browsers and gives the address a
// passkey, a live code, a list kept by hand and a list a feed keeps.
func guestAccount(t *testing.T) (srv *Server, sender *captureSender, tab, other *client) {
	t.Helper()
	srv, sender = guestServer(t)
	ctx := context.Background()
	tab, other = newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginGuest(t, tab, sender, deleteGuest)
	loginGuest(t, other, sender, deleteGuest)
	if _, err := srv.store.CreatePasskey(ctx, store.Passkey{Email: deleteGuest, CredentialID: []byte("cred-1"), Alg: -7, PublicKey: []byte("key"), UserHandle: []byte("handle"), Label: "iPhone", CreatedAt: srv.now()}); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SaveCode(ctx, deleteGuest, "a-code-hash", srv.now().Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{"helpers", "fed"} {
		if err := srv.store.CreateGroup(ctx, g, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := srv.store.AddGroupMembers(ctx, g, []string{deleteGuest, "someone@elsewhere.org"}); err != nil {
			t.Fatal(err)
		}
	}
	srv.feeds.feeds["fed"] = config.GroupFeed{Group: "fed", URL: "https://feed.invalid/", Token: testFeedToken}
	return srv, sender, tab, other
}

// accountData reports what the gateway still holds for the address.
func accountData(t *testing.T, srv *Server, addr string) (passkeys int, code bool, groups []string) {
	t.Helper()
	ctx := context.Background()
	pks, err := srv.store.ListPasskeys(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	code, err = srv.store.HasRecentCode(ctx, addr, srv.now())
	if err != nil {
		t.Fatal(err)
	}
	groups, err = srv.store.GroupMembershipsOf(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	return len(pks), code, groups
}

// A guest deletes their account from Your sessions after confirming it. Every
// session of the address ends, on every browser; the passkeys, the live code
// and the membership of the list kept by hand go; the feed's membership, the
// cutoff and the sign-in log stay; the guest is emailed and the event is
// recorded. A second tab, a second press and the other browser then delete
// nothing more, and the address can sign in again as a new guest.
func TestGuestDeletesTheirAccount(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, tab, other := guestAccount(t)
	ctx := context.Background()

	if !strings.Contains(tab.get("/sessions", nil).Body.String(), `href="/account/delete">Delete your account</a>`) {
		t.Fatal("Your sessions does not link a guest to Delete your account")
	}
	page := tab.get("/account/delete", nil)
	body := page.Body.String()
	for _, want := range []string{msgDelTitle, msgDelFirst, msgDelSecond, msgDelThird, msgDelButton, msgSessCancel, `action="/account/delete"`} {
		if page.Code != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("the confirmation (%d) does not show %q", page.Code, want)
		}
	}
	if liveCount(srv, deleteGuest) != 2 {
		t.Fatal("drawing the confirmation changed something")
	}
	tabCSRF := adminCSRF(t, tab, "/account/delete")
	otherCSRF := adminCSRF(t, other, "/account/delete")

	rec := tab.postForm("/account/delete", url.Values{"csrf": {tabCSRF}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), msgDelDone) {
		t.Fatalf("delete = %d %q", rec.Code, rec.Body.String())
	}
	if _, held := tab.cookies[session.SessionCookie]; held {
		t.Error("the browser kept its session cookie")
	}
	if n := liveCount(srv, deleteGuest); n != 0 {
		t.Fatalf("%d sessions survived the deletion", n)
	}
	if verifyAny(t, srv, other).Code == http.StatusOK {
		t.Fatal("the guest's other browser is still signed in")
	}
	pks, code, groups := accountData(t, srv, deleteGuest)
	if pks != 0 || code || !slices.Equal(groups, []string{"fed"}) {
		t.Errorf("after deletion: %d passkeys, code %v, groups %v; want 0, false, [fed]", pks, code, groups)
	}
	if _, _, g := accountData(t, srv, "someone@elsewhere.org"); len(g) != 2 {
		t.Errorf("another member's lists changed: %v", g)
	}
	cut, err := srv.store.(*store.SQLite).ListSessionCutoffs(ctx)
	if err != nil || cut[deleteGuest] == 0 {
		t.Errorf("the address's cutoff was not kept: %v %v", cut, err)
	}
	if n := authEvents(t, srv, deleteGuest)[store.AuthEventAccountDelete]; n != 1 {
		t.Errorf("%d account_delete events, want 1", n)
	}
	if authEvents(t, srv, deleteGuest)[store.AuthEventLogin] == 0 {
		t.Error("the sign-in log was deleted")
	}
	m := waitNotice(t, sender, deleteGuest, msgDelSubject)
	want := "We have deleted your account at auth.example.com and signed you out on every device.\n\n" + msgDelAgain + "\n"
	if m.Text != want || !strings.Contains(m.HTML, msgDelAgain) || strings.Contains(m.HTML, "<a class=\"em\"") {
		t.Errorf("the notice reads %q", m.Text)
	}

	// A second press in the same tab, and a press in the other browser with
	// the token it drew before, find the session ended, get the approved
	// expiry message and delete nothing.
	for _, c := range []struct {
		c    *client
		csrf string
	}{{tab, tabCSRF}, {other, otherCSRF}} {
		if rec := c.c.postForm("/account/delete", url.Values{"csrf": {c.csrf}}); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), msgDelExpired) {
			t.Errorf("a repeated delete = %d", rec.Code)
		}
	}
	if authEvents(t, srv, deleteGuest)[store.AuthEventAccountDelete] != 1 || noticesTo(sender, deleteGuest, msgDelSubject) != 1 {
		t.Error("a repeated delete deleted again")
	}
	if _, _, g := accountData(t, srv, deleteGuest); !slices.Equal(g, []string{"fed"}) {
		t.Errorf("a repeated delete changed the lists: %v", g)
	}

	// The address signs in again as a new guest.
	again := newClient(t, srv.Handler())
	loginGuest(t, again, sender, deleteGuest)
	if id := readSession(t, srv, again); id.Kind != session.KindGuest {
		t.Errorf("signing in again gave kind %q, want a guest", id.Kind)
	}
}

// Two presses at once, from two tabs of one browser, delete once: the second
// finds the guest's own session ended under the lock.
func TestAccountDeleteTwoTabsAtOnce(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _, tab, _ := guestAccount(t)
	id := readSession(t, srv, tab)
	first, live, err := srv.deleteGuestAccount(context.Background(), id, srv.now())
	if err != nil || !live || len(first.Passkeys) != 1 {
		t.Fatalf("first: %d passkeys, live %v, err %v", len(first.Passkeys), live, err)
	}
	second, live, err := srv.deleteGuestAccount(context.Background(), id, srv.now())
	if err != nil || live || second.Passkeys != nil || second.Lists != nil {
		t.Fatalf("second: %+v, live %v, err %v", second, live, err)
	}
}

// A forged post deletes nothing: one from another origin, one without the
// form token and one with a wrong token. A missing or wrong token gets the
// approved expiry message.
func TestAccountDeleteRefusesForgedPosts(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, tab, _ := guestAccount(t)
	csrf := adminCSRF(t, tab, "/account/delete")

	req := httptest.NewRequest(http.MethodPost, "/account/delete", strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example.net")
	if rec := tab.do(req); rec.Code != http.StatusForbidden {
		t.Errorf("a cross-origin delete = %d, want 403", rec.Code)
	}
	for _, form := range []url.Values{{}, {"csrf": {"not-the-token"}}} {
		rec := tab.postForm("/account/delete", form)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "This page had expired, so we have not deleted your account. Open Your sessions and try again.") {
			t.Errorf("a delete with token %q = %d %q", form.Get("csrf"), rec.Code, rec.Body.String())
		}
	}
	if pks, code, groups := accountData(t, srv, deleteGuest); liveCount(srv, deleteGuest) != 2 || pks != 1 || !code || len(groups) != 2 {
		t.Fatal("a forged delete changed the account")
	}
	if authEvents(t, srv, deleteGuest)[store.AuthEventAccountDelete] != 0 {
		t.Error("a forged delete was recorded")
	}
}

// Only a guest may delete their account. Staff, an administrator, a member
// and a card's session have no link, are sent away from the confirmation,
// and delete nothing with a valid form token. A guest session whose address
// has since become a member is refused too.
func TestAccountDeleteIsForGuestsOnly(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := guestServer(t)
	ctx := context.Background()
	testGuardApp(t, srv, "closed")
	mustAssign(t, srv, store.RoleAssignment{App: "closed", Role: "user", Kind: store.AssignPerson, Ref: "p@elsewhere.org", How: store.AssignedByAdmin})

	promoted := newClient(t, srv.Handler())
	loginGuest(t, promoted, sender, "later@elsewhere.org")
	promotedCSRF := adminCSRF(t, promoted, "/account/delete")
	mustAssign(t, srv, store.RoleAssignment{App: "closed", Role: "user", Kind: store.AssignPerson, Ref: "later@elsewhere.org", How: store.AssignedByAdmin})

	cases := []struct {
		name, addr string
		c          *client
	}{
		{"staff", "amy@example.com", mintSession(t, srv, session.Identity{Email: "amy@example.com", Groups: "user"}, time.Hour)},
		{"administrator", "admin@example.com", mintSession(t, srv, session.Identity{Email: "admin@example.com", Groups: "admin"}, time.Hour)},
		{"member", "p@elsewhere.org", mintSession(t, srv, session.Identity{Email: "p@elsewhere.org", Groups: "user", Kind: session.KindMember}, time.Hour)},
		{"card", "p@elsewhere.org", mintSession(t, srv, session.Identity{Email: "p@elsewhere.org", Groups: "bg", Kind: session.KindBreakGlass}, time.Hour)},
		{"guest become member", "later@elsewhere.org", promoted},
	}
	for _, tc := range cases {
		if _, err := srv.store.CreatePasskey(ctx, store.Passkey{Email: tc.addr, CredentialID: []byte("cred-" + tc.name), Alg: -7, PublicKey: []byte("key"), UserHandle: []byte("h-" + tc.name), Label: "iPhone", CreatedAt: srv.now()}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := liveCount(srv, tc.addr)
			if strings.Contains(tc.c.get("/sessions", nil).Body.String(), "/account/delete") {
				t.Error("Your sessions links to Delete your account")
			}
			if rec := tc.c.get("/account/delete", nil); rec.Code != http.StatusFound || strings.Contains(rec.Body.String(), msgDelButton) {
				t.Errorf("the confirmation = %d", rec.Code)
			}
			csrf := promotedCSRF
			if tc.c != promoted {
				csrf = mintCSRF(t, srv, tc.c)
			}
			if rec := tc.c.postForm("/account/delete", url.Values{"csrf": {csrf}}); rec.Code != http.StatusFound || strings.Contains(rec.Body.String(), msgDelDone) {
				t.Errorf("the delete = %d", rec.Code)
			}
			if pks, _, _ := accountData(t, srv, tc.addr); pks == 0 || liveCount(srv, tc.addr) != before {
				t.Errorf("the delete removed something: %d passkeys, %d sessions (was %d)", pks, liveCount(srv, tc.addr), before)
			}
			if authEvents(t, srv, tc.addr)[store.AuthEventAccountDelete] != 0 {
				t.Error("the delete was recorded")
			}
		})
	}
}

// The Activity page names the event.
func TestAccountDeleteInActivity(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, tab, _ := guestAccount(t)
	tab.postForm("/account/delete", url.Values{"csrf": {adminCSRF(t, tab, "/account/delete")}})
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	if body := admin.get("/admin/access?email="+url.QueryEscape(deleteGuest), nil).Body.String(); !strings.Contains(body, msgDelAccess) {
		t.Error("the Activity page does not show Deleted their guest account")
	}
}

// mintCSRF gives c a valid form token for its own session, as a page with a
// form would.
func mintCSRF(t *testing.T, srv *Server, c *client) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/sessions", nil)
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	tok, err := srv.sessions.EnsureCSRF(rec, req, csrfTTL, srv.now())
	if err != nil {
		t.Fatal(err)
	}
	for _, ck := range rec.Result().Cookies() {
		c.cookies[ck.Name] = ck
	}
	return tok
}
