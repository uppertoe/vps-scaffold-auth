package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// The Back button after a sign-in re-sends the sign-in POST. iPhone Safari
// builds that request's Origin from the history entry's referrer, empty
// under the sign-in page's no-referrer policy, and its Sec-Fetch-Site from
// the page being left, the app (WebKit FrameLoader::loadDifferentDocumentItem
// and CachedResourceLoader::computeFetchMetadataSite).
var backFromApp = map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}

// The other foreign shapes a signed-in browser is sent on from as well.
var resentShapes = []browserProfile{
	{"Back from a sibling app (iPhone Safari)", backFromApp},
	{"sibling host form, Origin set", map[string]string{"Origin": "https://app.example.com", "Sec-Fetch-Site": "same-site"}},
	{"foreign Origin, cross-site", map[string]string{"Origin": "https://evil.example.org", "Sec-Fetch-Site": "cross-site"}},
	{"foreign Origin, no Sec-Fetch-Site", map[string]string{"Origin": "https://evil.example.org"}},
	{"Origin null, cross-site", map[string]string{"Origin": "null", "Sec-Fetch-Site": "cross-site"}},
}

// assertUntouched checks that a sent-on request changed no cookie and sent
// no mail.
func assertUntouched(t *testing.T, rec interface{ Result() *http.Response }, sender *captureSender) {
	t.Helper()
	if cks := rec.Result().Cookies(); len(cks) != 0 {
		t.Errorf("the response set cookies: %v", cks)
	}
	if !noEmailSent(sender) {
		t.Error("a code was sent")
	}
}

func TestBackToSignInFormSendsSignedInBrowserOn(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	const caffeine = "https://caffeine.example.com/doses?x=1"
	for _, p := range resentShapes {
		for _, path := range []string{"/request", "/verify-code"} {
			t.Run(p.name+" "+path, func(t *testing.T) {
				srv, sender := testServer(t)
				c := newClient(t, srv.Handler())
				loginAs(t, c, sender, "user@example.com", url.Values{"rd": {caffeine}})
				before := c.cookies[session.SessionCookie].Value
				sender.reset()

				form := url.Values{"email": {"other@example.com"}, "code": {"000000"}, "rd": {caffeine}}
				rec := c.postWith(path, form, p.headers)
				if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != caffeine {
					t.Fatalf("%s = %d to %q, want 303 to %s", path, rec.Code, rec.Header().Get("Location"), caffeine)
				}
				assertUntouched(t, rec, sender)
				if c.cookies[session.SessionCookie].Value != before {
					t.Error("the session changed")
				}
				if id := sessionOf(t, srv, c); id.Email != "user@example.com" {
					t.Errorf("session is %q, want user@example.com", id.Email)
				}
			})
		}
	}
}

func TestBackToSignInFormWithUnusableRDLandsOnWelcome(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	for _, rd := range []string{"", "https://evil.example.org/", "https://example.com/", "javascript:alert(1)", "//evil.example.org/"} {
		for _, path := range []string{"/request", "/verify-code"} {
			t.Run(path+" rd="+rd, func(t *testing.T) {
				srv, sender := testServer(t)
				c := newClient(t, srv.Handler())
				loginAs(t, c, sender, "user@example.com", nil)
				sender.reset()
				rec := c.postWith(path, url.Values{"email": {"user@example.com"}, "rd": {rd}}, backFromApp)
				if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://auth.example.com/welcome" {
					t.Fatalf("%s = %d to %q, want 303 to the welcome page", path, rec.Code, rec.Header().Get("Location"))
				}
				assertUntouched(t, rec, sender)
			})
		}
	}
}

// The destination may also ride in the query.
func TestBackToSignInFormTakesRDFromQuery(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	rec := c.postWith("/request?rd="+url.QueryEscape("https://caffeine.example.com/"), url.Values{"email": {"user@example.com"}}, backFromApp)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://caffeine.example.com/" {
		t.Fatalf("/request = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
}

// With no session, or a session the gateway no longer honours, the refusal
// page is shown exactly as before and nothing is sent.
func TestBackToSignInFormWithoutSessionIsRefused(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	for _, p := range resentShapes {
		t.Run(p.name, func(t *testing.T) {
			srv, sender := testServer(t)
			c := newClient(t, srv.Handler())
			sender.reset()
			for _, path := range []string{"/request", "/verify-code", "/totp"} {
				rec := c.postWith(path, url.Values{"email": {"user@example.com"}, "code": {"000000"}, "rd": {"https://caffeine.example.com/"}}, p.headers)
				if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Please start from the sign-in page") {
					t.Errorf("%s = %d, want the refusal page", path, rec.Code)
				}
			}
			if !noEmailSent(sender) {
				t.Error("a refused request sent mail")
			}
		})
	}
}

func TestBackToSignInFormWithEndedSessionIsRefused(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	stale := c.cookies[session.SessionCookie]
	c.postWith("/logout", nil, nil)
	c.cookies[session.SessionCookie] = stale // the browser kept the old cookie
	rec := c.postWith("/request", url.Values{"email": {"user@example.com"}, "rd": {"https://caffeine.example.com/"}}, backFromApp)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("/request with an ended session = %d, want 403", rec.Code)
	}
}

// A break-glass card never signs in through these forms, so its browser is
// shown the refusal as before, and its session is left alone.
func TestBackToSignInFormWithCardSessionIsRefused(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	token := mintCardAs(t, srv, "Warehouse", staffHarnessApp, "user")
	c := newClient(t, srv.Handler())
	c.scan(token)
	if id := sessionOf(t, srv, c); id.Kind != session.KindBreakGlass {
		t.Fatalf("the scan did not start a card session: %+v", id)
	}
	before := c.cookies[session.SessionCookie].Value
	sender.reset()
	for _, path := range []string{"/request", "/verify-code", "/totp"} {
		rec := c.postWith(path, url.Values{"email": {"user@example.com"}, "code": {"000000"}, "rd": {"https://caffeine.example.com/"}}, backFromApp)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Please start from the sign-in page") {
			t.Errorf("%s = %d, want the refusal page", path, rec.Code)
		}
	}
	if c.cookies[session.SessionCookie].Value != before {
		t.Error("the card session changed")
	}
	if !noEmailSent(sender) {
		t.Error("a refused request sent mail")
	}
}

// A re-sent admin code form goes to the admin door when the session does not
// hold the admin tier, so the second step is never skipped, and on to the
// destination when it does. The code is not checked either way.
func TestBackToTOTPForm(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServerWith(t, func(c *config.Config) { c.TOTPEnabled = true })
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	before := c.cookies[session.SessionCookie].Value
	rec := c.postWith("/totp", url.Values{"code": {"000000"}, "rd": {"https://auth.example.com/admin/"}}, backFromApp)
	want := "https://auth.example.com/totp?rd=" + url.QueryEscape("https://auth.example.com/admin/")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
		t.Fatalf("/totp without the tier = %d to %q, want 303 to %s", rec.Code, rec.Header().Get("Location"), want)
	}
	if c.cookies[session.SessionCookie].Value != before {
		t.Error("the session changed")
	}
	if id := sessionOf(t, srv, c); srv.adminTierHeld(id) {
		t.Error("the re-sent form gave the admin tier")
	}

	// With TOTP off every administrator holds the tier.
	srv2, sender2 := testServer(t)
	c2 := newClient(t, srv2.Handler())
	loginAs(t, c2, sender2, "admin@example.com", nil)
	rec = c2.postWith("/totp", url.Values{"rd": {"https://caffeine.example.com/"}}, backFromApp)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://caffeine.example.com/" {
		t.Fatalf("/totp with the tier = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
}

// The other forms that check the origin are unchanged: a signed-in browser
// posting /logout from a sibling host is refused, not sent on.
func TestLogoutStillRefusesSignedInForeignPost(t *testing.T) {
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	if rec := c.postWith("/logout", nil, backFromApp); rec.Code != http.StatusForbidden {
		t.Fatalf("/logout = %d, want 403", rec.Code)
	}
}

// The passkey sign-in is a sign-in form too. After a passkey sign-in that
// ends on an app (by the address-form stop or straight on), Back re-sends
// the spent passkey post: a signed-in browser is sent on to the destination
// with a 303, without acting. Without a session, or with a card's, the
// refusal is shown as before.
func TestBackToPasskeyForm(t *testing.T) {
	// Standard build only: passkeys are closed in the demonstration build.
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	setForm(t, srv, staffHarnessGroup, "first.last")
	a, _ := addPasskeyFromPage(t, srv, sender, "smithteam@example.com")
	c, first := passkeySignIn(t, srv, a, appRD)
	if first.Code != http.StatusSeeOther {
		t.Fatalf("passkey sign-in: %d", first.Code)
	}
	// The spent post, as Back re-sends it: the same challenge's answer.
	spent := url.Values{"id": {"AAAA"}, "clientDataJSON": {"AAAA"}, "authenticatorData": {"AAAA"}, "signature": {"AAAA"}, "userHandle": {"AAAA"}, "rd": {appRD}}
	for _, p := range resentShapes {
		before := c.cookies[session.SessionCookie].Value
		sender.reset()
		rec := c.postWith("/passkey/login", spent, p.headers)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != appRD {
			t.Errorf("%s: %d to %q, want 303 to %s", p.name, rec.Code, rec.Header().Get("Location"), appRD)
		}
		assertUntouched(t, rec, sender)
		if c.cookies[session.SessionCookie].Value != before {
			t.Errorf("%s: the session changed", p.name)
		}
	}

	rec := newClient(t, srv.Handler()).postWith("/passkey/login", spent, backFromApp)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Please start from the sign-in page") {
		t.Errorf("no session: %d, want the refusal page", rec.Code)
	}
	card := newClient(t, srv.Handler())
	card.scan(mintCardAs(t, srv, "Warehouse", staffHarnessApp, "user"))
	if rec := card.postWith("/passkey/login", spent, backFromApp); rec.Code != http.StatusForbidden {
		t.Errorf("card session: %d, want the refusal page", rec.Code)
	}
}
