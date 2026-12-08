package server

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// A form token is bound to the session row that asked for it, not to the
// address: it is refused under another session of the same person, and it
// dies with its session, including when "Sign out on every other device"
// gives this browser's session a new row.
func TestFormTokenDiesWithItsSession(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	laptop, phone := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, laptop, sender, "amy@example.com", nil)
	loginAs(t, phone, sender, "amy@example.com", nil)
	tok := adminCSRF(t, laptop, "/sessions?confirm=others")

	// The laptop's token and its cookie, carried to the phone: another
	// session of the same address.
	phone.cookies[session.CSRFCookie] = laptop.cookies[session.CSRFCookie]
	if rec := phone.postForm("/sessions/end-others", url.Values{"csrf": {tok}}); rec.Code != http.StatusForbidden {
		t.Fatalf("a token from another session of the same address: %d, want 403", rec.Code)
	}
	if verifyAny(t, srv, laptop).Code != http.StatusOK {
		t.Fatal("the refused post ended the laptop's session")
	}

	// The laptop signs out every other device: its own session goes on
	// under a new row, and the token from before is refused.
	if rec := laptop.postForm("/sessions/end-others", url.Values{"csrf": {tok}}); rec.Code != http.StatusFound {
		t.Fatalf("sign out every other device: %d", rec.Code)
	}
	if rec := laptop.postForm("/sessions/end-others", url.Values{"csrf": {tok}}); rec.Code != http.StatusForbidden {
		t.Errorf("the token from before signing out every other device: %d, want 403", rec.Code)
	}
	// Signing out ends the session, and its token with it: a new sign-in
	// in the same browser does not revive it.
	loginAs(t, phone, sender, "amy@example.com", nil)
	laptop.get("/sessions", nil) // shows, and so clears, the notice of the last action
	fresh := adminCSRF(t, laptop, "/sessions?confirm=others")
	if fresh == tok {
		t.Fatal("the page gave the old token again")
	}
	laptop.postForm("/logout", url.Values{})
	loginAs(t, laptop, sender, "amy@example.com", nil)
	if rec := laptop.postForm("/sessions/end-others", url.Values{"csrf": {fresh}}); rec.Code != http.StatusForbidden {
		t.Errorf("a token from a session that was signed out: %d, want 403", rec.Code)
	}
	if verifyAny(t, srv, phone).Code != http.StatusOK {
		t.Error("a refused post ended the phone's session")
	}
}
