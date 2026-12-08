package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/otp"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// A scan by someone who already holds a normal session must NOT clobber it with
// an emergency session: they are redirected on their own identity, an offer
// cookie is set for the one-tap follow-through, and the scan is audited as
// "redirected" rather than "granted".
func TestBreakGlassScanWithSessionRedirectsNotGrants(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	normal := c.cookies[session.SessionCookie].Value

	token := mintCode(t, srv, "Lab 1", "g")
	rec := c.scan(token)
	if rec.Code != http.StatusFound {
		t.Fatalf("scan status = %d, want 302", rec.Code)
	}
	// Normal session preserved (not replaced by a break-glass one).
	if got := c.cookies[session.SessionCookie].Value; got != normal {
		t.Error("scan overwrote the existing normal session")
	}
	// Their normal identity is intact: /verify on a route their domain satisfies
	// returns their email (a break-glass downgrade would fail the domain gate).
	if rec := c.get("/verify", anyGuard(t, srv)); rec.Header().Get("Remote-Email") != "user@example.com" {
		t.Errorf("identity after scan = %q, want the normal user", rec.Header().Get("Remote-Email"))
	}
	// Offer cookie set for the one-tap grant.
	if c.cookies[session.OfferCookie] == nil {
		t.Error("no break-glass offer cookie set")
	}
	// Audited as redirected, not granted.
	events, err := withoutViews(srv.store.ListBreakGlassEvents(context.Background(), 0, 10, 0))
	if err != nil || len(events) != 1 || events[0].Outcome != store.OutcomeRedirected {
		t.Fatalf("events = %+v, err=%v; want one 'redirected'", events, err)
	}
}

// After a redirect-first scan, the denial page offers one-tap emergency access
// and — deliberately, since time is critical — does NOT offer the email-login
// detour.
func TestDeniedPageOffersEmergencyOnly(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	mintScanToken(t, srv, c, "Lab 1", "g")

	body := c.get("/denied?rd=https://app.example.com/", nil).Body.String()
	if !strings.Contains(body, `action="/break/activate"`) || !strings.Contains(body, "Use emergency access") {
		t.Error("denied page missing the emergency-access action")
	}
	if strings.Contains(body, "Sign in to continue") || strings.Contains(body, "different account") {
		t.Error("denied page still offers the email-login flow during a break-glass emergency")
	}
}

// Activating a pending offer mints the emergency session, clears the offer, and
// audits a grant. The resulting session reaches only the card's group.
func TestBreakGlassActivateGrants(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	mintScanToken(t, srv, c, "Lab 1", "g")

	rec := c.postForm("/break/activate", url.Values{"csrf": {denialCSRF(t, c)}})
	if rec.Code != http.StatusFound {
		t.Fatalf("activate status = %d, want 302", rec.Code)
	}
	if c.cookies[session.OfferCookie] != nil {
		t.Error("offer cookie not cleared after activation")
	}
	rec = c.get("/verify", groupGuard(t, srv, "g"))
	if rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "user" {
		t.Fatalf("/verify after activate = %d roles=%q, want 200 user", rec.Code, rec.Header().Get("Remote-Roles"))
	}
	events, _ := withoutViews(srv.store.ListBreakGlassEvents(context.Background(), 0, 10, 0))
	if len(events) != 2 || events[0].Outcome != store.OutcomeGranted {
		t.Fatalf("events = %+v, want a 'granted' after the 'redirected'", events)
	}
}

// The offer cookie alone must NOT authorize activation: a same-site sibling can
// make the browser send the Lax offer cookie on a forged POST, but cannot read
// or guess the CSRF token. A missing/forged token is rejected and grants nothing.
func TestBreakGlassActivateRejectsForgedCSRF(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	mintScanToken(t, srv, c, "Lab 1", "g")

	rec := c.postForm("/break/activate", url.Values{"csrf": {"forged"}})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("forged-csrf activate = %d, want 403", rec.Code)
	}
	if rec := c.get("/verify", groupGuard(t, srv, "g")); rec.Code == http.StatusOK {
		t.Error("forged-csrf activation granted access")
	}
	if c.cookies[session.OfferCookie] == nil {
		t.Error("a rejected activation should leave the offer intact")
	}
}

// With a valid CSRF token but no pending offer, activation grants nothing and
// bounces to sign-in (the normal session, if any, is left untouched).
func TestBreakGlassActivateWithoutOffer(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	mintScanToken(t, srv, c, "Lab 1", "g")
	csrf := denialCSRF(t, c)
	// Drop the offer but keep the valid CSRF token.
	delete(c.cookies, session.OfferCookie)

	rec := c.postForm("/break/activate", url.Values{"csrf": {csrf}})
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 to login", rec.Code)
	}
	if rec := c.get("/verify", groupGuard(t, srv, "g")); rec.Code == http.StatusOK {
		t.Error("activation without an offer granted access")
	}
}

// A session-less visitor (e.g. the normal session expired after the scan) is not
// offered one-tap emergency access -- the denial page hides the button, and a
// forced activation is refused and grants nothing. They must re-scan the physical
// code, which grants directly.
func TestBreakGlassActivateRequiresLiveSession(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	mintScanToken(t, srv, c, "Lab 1", "g")
	csrf := denialCSRF(t, c) // button + token present while signed in

	// Session expires; the offer and CSRF cookies remain.
	delete(c.cookies, session.SessionCookie)

	// The denial page no longer offers emergency access.
	body := c.get("/denied?rd=https://app.example.com/", nil).Body.String()
	if strings.Contains(body, "Use emergency access") {
		t.Error("emergency button shown to a session-less visitor")
	}
	// A forced activation grants nothing.
	rec := c.postForm("/break/activate", url.Values{"csrf": {csrf}})
	if rec.Code == http.StatusFound {
		t.Fatalf("session-less activation succeeded (status %d)", rec.Code)
	}
	if c.cookies[session.SessionCookie] != nil {
		t.Error("session-less activation minted a session")
	}
}

// plantFlowCookies gives c a pending offer for the card behind token and a
// form token minted for whatever session c holds now (none, or a card's), as
// a browser could be made to hold them. The token is a valid one, so only
// the activation's own session check stands between it and a grant.
func plantFlowCookies(t *testing.T, srv *Server, c *client, token string) string {
	t.Helper()
	code, _, err := srv.store.LookupBreakGlassByTokenHash(context.Background(), otp.Hash(token))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if err := srv.sessions.SetOffer(rec, session.Offer{CodeID: code.ID, Label: code.Label, Gen: cardGeneration(code)}, time.Minute, srv.now()); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/denied", nil)
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	csrf, err := srv.sessions.EnsureCSRF(rec, req, csrfTTL, srv.now())
	if err != nil {
		t.Fatal(err)
	}
	for _, ck := range rec.Result().Cookies() {
		c.cookies[ck.Name] = ck
	}
	return csrf
}

// Activation needs a live normal session, and nothing else stands in for
// one: a browser with no session, or with a card's session, that holds an
// offer and a valid form token for the session it has is still refused, and
// no card session is started. Without the check, a sibling app that holds a
// card's token could force emergency access into a browser that has no
// session.
func TestBreakGlassActivateNeedsANormalSessionEvenWithAValidToken(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _ := testServer(t)
	token := mintCode(t, srv, "Lab 1", "g")
	for name, c := range map[string]*client{
		"no session":     newClient(t, srv.Handler()),
		"a card session": mintSession(t, srv, session.Identity{Email: "breakglass:Other", Kind: session.KindBreakGlass}, time.Hour),
	} {
		before := c.cookies[session.SessionCookie]
		csrf := plantFlowCookies(t, srv, c, token)
		rec := c.postForm("/break/activate", url.Values{"csrf": {csrf}})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Your sign-in is no longer active") {
			t.Errorf("%s: activate = %d, want the 403 asking for a new scan", name, rec.Code)
		}
		if after := c.cookies[session.SessionCookie]; (before == nil) != (after == nil) || (after != nil && after.Value != before.Value) {
			t.Errorf("%s: activation changed the session cookie", name)
		}
	}
	events, _ := withoutViews(srv.store.ListBreakGlassEvents(context.Background(), 0, 10, 0))
	for _, e := range events {
		if e.Outcome == store.OutcomeGranted {
			t.Errorf("activation without a normal session was recorded as a grant: %+v", e)
		}
	}
}

// A card revoked between scan and activation grants nothing.
func TestBreakGlassActivateRevokedCode(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	token := mintScanToken(t, srv, c, "Lab 1", "g")

	csrf := denialCSRF(t, c)
	code, _, _ := srv.store.LookupBreakGlassByTokenHash(context.Background(), otp.Hash(token))
	if err := srv.store.RevokeBreakGlassCode(context.Background(), code.ID); err != nil {
		t.Fatal(err)
	}
	rec := c.postForm("/break/activate", url.Values{"csrf": {csrf}})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("activate revoked = %d, want 404", rec.Code)
	}
	if rec := c.get("/verify", groupGuard(t, srv, "g")); rec.Code == http.StatusOK {
		t.Error("activation of a revoked card granted access")
	}
}

// An existing break-glass session has no richer identity to preserve, so a
// further scan mints a fresh grant rather than deferring.
func TestBreakGlassScanOverBreakGlassGrantsFresh(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _ := testServer(t)
	c := newClient(t, srv.Handler())
	t1 := mintCode(t, srv, "Lab 1", "g1")
	if rec := c.scan(t1); rec.Code != http.StatusFound {
		t.Fatalf("first scan = %d", rec.Code)
	}
	t2 := mintCode(t, srv, "Lab 2", "g2")
	if rec := c.scan(t2); rec.Code != http.StatusFound {
		t.Fatalf("second scan = %d", rec.Code)
	}
	if c.cookies[session.OfferCookie] != nil {
		t.Error("scan over a break-glass session should not defer to an offer")
	}
	// The latest grant governs: the session now reaches g2.
	if rec := c.get("/verify", groupGuard(t, srv, "g2")); rec.Code != http.StatusOK {
		t.Fatalf("/verify g2 after re-scan = %d, want 200", rec.Code)
	}
	events, _ := withoutViews(srv.store.ListBreakGlassEvents(context.Background(), 0, 10, 0))
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2 grants", len(events))
	}
	for _, e := range events {
		if e.Outcome != store.OutcomeGranted {
			t.Errorf("outcome = %q, want all granted", e.Outcome)
		}
	}
}

// mintScanToken mints a card and scans it as the (already signed-in) client,
// leaving a pending offer. Returns the raw token.
func mintScanToken(t *testing.T, srv *Server, c *client, label, group string) string {
	t.Helper()
	token := mintCode(t, srv, label, group)
	if rec := c.scan(token); rec.Code != http.StatusFound {
		t.Fatalf("scan status = %d, want 302", rec.Code)
	}
	if c.cookies[session.OfferCookie] == nil {
		t.Fatal("expected an offer cookie after scanning while signed in")
	}
	return token
}

// denialCSRF loads the denial page (which, with an offer pending, sets the CSRF
// cookie and embeds the token in the activation form) and returns the token.
func denialCSRF(t *testing.T, c *client) string {
	t.Helper()
	return extractCSRF(t, c.get("/denied?rd=https://app.example.com/", nil).Body.String())
}

// An offer made before a card is re-minted cannot be activated after it.
func TestBreakGlassActivateRefusedAfterRemint(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	mintScanToken(t, srv, c, "Lab 1", "g")
	codes, _ := srv.store.ListBreakGlassCodes(context.Background())
	if err := srv.store.RemintBreakGlassCode(context.Background(), codes[0].ID, "enc-new", "hash-new"); err != nil {
		t.Fatal(err)
	}
	if rec := c.postForm("/break/activate", url.Values{"csrf": {denialCSRF(t, c)}}); rec.Code == http.StatusFound {
		t.Fatal("an offer from before the re-mint was activated")
	}
	if rec := c.get("/verify", groupGuard(t, srv, "g")); rec.Code == http.StatusOK {
		t.Fatal("the re-minted card granted a session")
	}
}
