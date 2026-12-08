package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// The session cookie's names under TLS: the __Secure- name, and the plain
// name the release before set (read until 30 June 2027).
const (
	newSessionName = "__Secure-" + session.SessionCookie
	oldSessionName = session.SessionCookie
)

// tlsServer is a test server with Secure cookies, as in production.
func tlsServer(t *testing.T) (*Server, *captureSender) {
	return testServerWith(t, func(c *config.Config) { c.CookieInsecure = false })
}

// setCookieLines returns the response's Set-Cookie lines for name.
func setCookieLines(rec *httptest.ResponseRecorder, name string) []string {
	var out []string
	for _, l := range rec.Header().Values("Set-Cookie") {
		if strings.HasPrefix(l, name+"=") {
			out = append(out, l)
		}
	}
	return out
}

// asOldRelease is a browser holding the session under the old name only, as
// the release before the prefix left it.
func asOldRelease(t *testing.T, srv *Server, signedIn *client) *client {
	t.Helper()
	ck := signedIn.cookies[newSessionName]
	if ck == nil {
		t.Fatalf("no session under %s: %v", newSessionName, signedIn.cookies)
	}
	return clientWith(t, srv, &http.Cookie{Name: oldSessionName, Value: ck.Value})
}

// Signing in under TLS sets the session under the __Secure- name and
// expires the old name, with the cookie domain and Path=/ so the expiry
// takes.
func TestSignInSetsTheSecureNameAndExpiresTheOld(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := tlsServer(t)
	c := newClient(t, srv.Handler())
	sender.reset()
	c.postForm("/request", url.Values{"email": {"amy@example.com"}})
	rec := c.postForm("/verify-code", url.Values{"code": {sender.code()}})
	if rec.Code != http.StatusFound {
		t.Fatalf("sign-in: %d", rec.Code)
	}
	if got := setCookieLines(rec, newSessionName); len(got) != 1 || !strings.Contains(got[0], "; Domain=example.com;") || !strings.Contains(got[0], "; Secure;") {
		t.Errorf("new name: %q", got)
	}
	if got := setCookieLines(rec, oldSessionName); len(got) != 1 || !strings.Contains(got[0], "Max-Age=0") || !strings.Contains(got[0], "; Path=/; Domain=example.com;") {
		t.Errorf("old name: %q, want one expiry with the cookie domain and Path=/", got)
	}
}

// A person signed in before the release, whose browser holds the session
// under the old name only, stays signed in, and is moved to the __Secure-
// name at the next renewal. The renewal answers a guard with that one
// cookie and nothing else, because the guard copies the gateway's
// Set-Cookie to the browser as one header; the old cookie stays in the
// browser, outranked, until it expires or an answer from the sign-in host
// expires it.
func TestOldSessionNameStaysSignedInAndMovesAtRenewal(t *testing.T) {
	srv, sender := tlsServer(t)
	guard := anyGuard(t, srv)
	signedIn := newClient(t, srv.Handler())
	loginAs(t, signedIn, sender, "amy@example.com", nil)
	token := signedIn.cookies[newSessionName].Value
	old := asOldRelease(t, srv, signedIn)

	// Before the renewal is due: admitted, and no cookie is written.
	rec := old.get("/verify", guard)
	if rec.Code != http.StatusOK || rec.Header().Get("Remote-User") != "amy@example.com" {
		t.Fatalf("the old name alone: %d as %q", rec.Code, rec.Header().Get("Remote-User"))
	}
	if got := rec.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("a request not due for renewal wrote %q", got)
	}
	// The sign-in host reads it too.
	if rec := old.get("/sessions", nil); rec.Code != http.StatusOK {
		t.Errorf("Your sessions with the old name: %d", rec.Code)
	}

	// At the renewal: the same token under the new name, alone.
	srv.now = func() time.Time { return time.Now().Add(srv.cfg.SessionRenew + time.Minute) }
	rec = old.get("/verify", guard)
	if rec.Code != http.StatusOK {
		t.Fatalf("renewal: %d", rec.Code)
	}
	all := rec.Header().Values("Set-Cookie")
	if len(all) != 1 || !strings.HasPrefix(all[0], newSessionName+"="+token+";") || strings.Contains(all[0], "Max-Age=0") {
		t.Fatalf("a renewal for a guard wrote %q, want the session under %s alone", all, newSessionName)
	}
	if old.cookies[newSessionName] == nil || old.cookies[oldSessionName] == nil {
		t.Fatalf("the browser holds %v, want both names", old.cookies)
	}
	// Both names, one token: admitted.
	if rec := old.get("/verify", guard); rec.Code != http.StatusOK {
		t.Errorf("after the move: %d", rec.Code)
	}

	// A new token from the sign-in host (signing out every other device)
	// expires the old name. Signing out every other device needs a recent
	// sign-in (fresh_auth.go), so the clock is taken back to the sign-in's.
	srv.now = time.Now
	loginAs(t, newClient(t, srv.Handler()), sender, "amy@example.com", nil)
	old2 := asOldRelease(t, srv, signedIn)
	csrf := adminCSRF(t, old2, "/sessions?confirm=others")
	rec = old2.postForm("/sessions/end-others", url.Values{"csrf": {csrf}})
	if got := setCookieLines(rec, newSessionName); len(got) != 1 {
		t.Fatalf("a new token on the sign-in host: %q", rec.Header().Values("Set-Cookie"))
	}
	if got := setCookieLines(rec, oldSessionName); len(got) != 1 || !strings.Contains(got[0], "Max-Age=0") {
		t.Errorf("the sign-in host did not expire the old name: %q", rec.Header().Values("Set-Cookie"))
	}
	if old2.cookies[oldSessionName] != nil || old2.cookies[newSessionName] == nil {
		t.Errorf("the browser holds %v, want the new name only", old2.cookies)
	}
}

// A cookie under the old name beside one under the new name is ignored,
// whoever planted it and whatever it holds: the request is read by the new
// name, in either order, and is not made ambiguous. A planted old cookie is
// read only in a browser that holds no new one, as any planted cookie was
// before the release. Two under the new name are still no session.
func TestOldSessionNameBesideTheNewIsIgnored(t *testing.T) {
	srv, sender := tlsServer(t)
	guard := anyGuard(t, srv)
	amy, eve := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	loginAs(t, eve, sender, "eve@example.com", nil)
	real, planted := amy.cookies[newSessionName].Value, eve.cookies[newSessionName].Value

	verifyAs := func(cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/verify", nil)
		for k, v := range guard {
			req.Header.Set(k, v)
		}
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	for _, cookie := range []string{
		oldSessionName + "=" + planted + "; " + newSessionName + "=" + real,
		newSessionName + "=" + real + "; " + oldSessionName + "=" + planted,
		oldSessionName + "=" + planted + "; " + newSessionName + "=" + real + "; " + oldSessionName + "=garbage",
	} {
		if rec := verifyAs(cookie); rec.Code != http.StatusOK || rec.Header().Get("Remote-User") != "amy@example.com" {
			t.Errorf("%s: %d as %q, want amy", cookie, rec.Code, rec.Header().Get("Remote-User"))
		}
	}
	// Two under the new name: no session, and the clear is held back.
	rec := verifyAs(newSessionName + "=" + real + "; " + newSessionName + "=" + planted)
	if rec.Code != http.StatusFound || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("two under the new name: %d, %q; want sign-in and no clear", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	// Two under the old name and none under the new: the same.
	rec = verifyAs(oldSessionName + "=" + real + "; " + oldSessionName + "=" + planted)
	if rec.Code != http.StatusFound || len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Errorf("two under the old name: %d, %q; want sign-in and no clear", rec.Code, rec.Header().Values("Set-Cookie"))
	}
	// An empty cookie under the new name does not open the fallback.
	if rec := verifyAs(newSessionName + "=; " + oldSessionName + "=" + planted); rec.Code != http.StatusFound {
		t.Errorf("an empty new cookie beside an old one: %d, want sign-in", rec.Code)
	}
}

// Signing out under TLS clears the session under both names, and sets the
// sign-out mark under both, so the sites that read only the old name still
// see it.
func TestSignOutClearsBothNames(t *testing.T) {
	srv, sender := tlsServer(t)
	for _, held := range []string{"the new name", "the old name", "both names"} {
		c := newClient(t, srv.Handler())
		loginAs(t, c, sender, "amy@example.com", nil)
		switch held {
		case "the old name":
			c = asOldRelease(t, srv, c)
		case "both names":
			c.cookies[oldSessionName] = &http.Cookie{Name: oldSessionName, Value: c.cookies[newSessionName].Value}
		}
		rec := c.postForm("/logout", url.Values{})
		if rec.Code != http.StatusFound {
			t.Fatalf("%s: sign-out %d", held, rec.Code)
		}
		for _, name := range []string{newSessionName, oldSessionName} {
			got := setCookieLines(rec, name)
			if len(got) != 1 || !strings.HasPrefix(got[0], name+"=;") || !strings.Contains(got[0], "Max-Age=0") || !strings.Contains(got[0], "; Path=/; Domain=example.com;") {
				t.Errorf("%s: %s cleared as %q", held, name, got)
			}
		}
		for _, name := range []string{"__Secure-" + session.SignedOutCookie, session.SignedOutCookie} {
			if got := setCookieLines(rec, name); len(got) != 1 || strings.Contains(got[0], "Max-Age=0") {
				t.Errorf("%s: mark %s set as %q", held, name, got)
			}
		}
		if len(c.cookies) != 0 && (c.cookies[newSessionName] != nil || c.cookies[oldSessionName] != nil) {
			t.Errorf("%s: the browser still holds %v", held, c.cookies)
		}
		if rec := verifyAny(t, srv, c); rec.Code != http.StatusFound {
			t.Errorf("%s: after sign-out /verify = %d", held, rec.Code)
		}
	}
}

// A session ended elsewhere, held under the old name, is cleared under both
// names on the way to sign-in and marked under both.
func TestEndedSessionUnderTheOldNameIsClearedAndMarked(t *testing.T) {
	srv, sender := tlsServer(t)
	guard := anyGuard(t, srv)
	phone, laptop := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, phone, sender, "amy@example.com", nil)
	loginAs(t, laptop, sender, "amy@example.com", nil)
	old := asOldRelease(t, srv, laptop)
	phone.postForm("/logout", url.Values{"everywhere": {"1"}})
	rec := old.get("/verify", guard)
	if rec.Code != http.StatusFound {
		t.Fatalf("an ended session under the old name: %d", rec.Code)
	}
	for _, name := range []string{newSessionName, oldSessionName} {
		if got := setCookieLines(rec, name); len(got) != 1 || !strings.Contains(got[0], "Max-Age=0") {
			t.Errorf("%s cleared as %q", name, got)
		}
	}
	for _, name := range []string{"__Secure-" + session.SignedOutCookie, session.SignedOutCookie} {
		if got := setCookieLines(rec, name); len(got) != 1 {
			t.Errorf("mark %s: %q", name, got)
		}
	}
	// A browser that carries a mark as recent under either name is not sent
	// another.
	for _, name := range []string{"__Secure-" + session.SignedOutCookie, session.SignedOutCookie} {
		again := asOldRelease(t, srv, laptop)
		again.cookies[name] = &http.Cookie{Name: name, Value: "99999999999"}
		if got := setCookieLines(again.get("/verify", guard), "__Secure-"+session.SignedOutCookie); len(got) != 0 {
			t.Errorf("a mark under %s held already: sent another %q", name, got)
		}
	}
}
