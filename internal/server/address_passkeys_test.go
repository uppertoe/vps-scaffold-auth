package server

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/totp"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

const appRD = "https://app.example.com/rota?week=2&x=%3Cy%3E"

// addPasskeyFromPage signs addr in with an emailed code on a phone and adds
// a passkey deliberately from Your passkeys, as anyone may whether or not
// the offer was shown. It returns the response to the code.
func addPasskeyFromPage(t *testing.T, srv *Server, sender *captureSender, addr string) (*passkeytest.Authenticator, *httptest.ResponseRecorder) {
	t.Helper()
	c := newClient(t, srv.Handler())
	signedIn := phoneSignIn(t, c, sender, addr)
	page := c.get("/passkeys", phone).Body.String()
	a := passkeytest.New()
	if rec := register(t, c, a, page, nil); rec.Code != http.StatusOK {
		t.Fatalf("%s: register from Your passkeys: %d %s", addr, rec.Code, rec.Body.String())
	}
	return a, signedIn
}

// passkeySignIn signs in a fresh browser with a's passkey, carrying rd.
func passkeySignIn(t *testing.T, srv *Server, a *passkeytest.Authenticator, rd string) (*client, *httptest.ResponseRecorder) {
	t.Helper()
	c := newClient(t, srv.Handler())
	login := "/login"
	if rd != "" {
		login += "?rd=" + url.QueryEscape(rd)
	}
	page := c.get(login, phone).Body.String()
	as := a.SignIn(pkRPID, pkOrigin, attr(t, page, "challenge"))
	return c, c.postWith("/passkey/login", url.Values{
		"id": {enc(as.CredentialID)}, "clientDataJSON": {enc(as.ClientDataJSON)}, "authenticatorData": {enc(as.AuthenticatorData)},
		"signature": {enc(as.Signature)}, "userHandle": {enc(as.UserHandle)}, "rd": {rd},
	}, phone)
}

func hasNotice(body string) bool {
	return strings.Contains(html.UnescapeString(body), codeNotice("example.com"))
}

// An alias's passkey signs the person in and answers with a 303 to the stop,
// a GET page with the notice and Continue to the validated destination.
// Reloading the stop is safe. With no destination, or one that is refused,
// the sign-in goes to the signed-in page, which has the notice itself.
func TestAliasPasskeyStopsOnTheNotice(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	setForm(t, srv, staffHarnessGroup, "first.last")
	a, _ := addPasskeyFromPage(t, srv, sender, "smithteam@example.com")

	c, rec := passkeySignIn(t, srv, a, appRD)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != srv.signedInURL(appRD) {
		t.Fatalf("passkey sign-in: %d to %q, want 303 to the stop", rec.Code, rec.Header().Get("Location"))
	}
	if strings.Contains(rec.Body.String(), codeNotice("example.com")) {
		t.Error("the passkey post's own response carries the stop")
	}
	// The session is established before the stop, and is staff as without it.
	if verifyAny(t, srv, c).Code != http.StatusOK {
		t.Fatal("the session is not issued alongside the redirect")
	}
	if id := readSession(t, srv, c); id.Email != "smithteam@example.com" || id.Kind != "" || id.PK == 0 {
		t.Errorf("session = %+v", id)
	}

	stop := c.get(rec.Header().Get("Location"), phone)
	body := stop.Body.String()
	if stop.Code != http.StatusOK || !hasNotice(body) {
		t.Fatalf("no stop: %d\n%s", stop.Code, body)
	}
	if !strings.Contains(body, "<title>"+msgAddressStopTitle) || !strings.Contains(body, "<h1>"+msgAddressStopTitle+"</h1>") {
		t.Errorf("the stop lacks its title:\n%s", body)
	}
	if want := `<a class="btn" href="` + html.EscapeString(appRD) + `">` + msgAddressStopContinue; !strings.Contains(body, want) {
		t.Errorf("Continue does not go to the destination; want %s in\n%s", want, body)
	}
	if want := html.EscapeString(srv.loginURL(appRD)); !strings.Contains(body, `href="`+want+`"`) {
		t.Errorf("the notice's link does not return to the destination; want %s", want)
	}
	if strings.Contains(body, "passkey.js") || strings.Contains(body, "<form") {
		t.Error("the stop runs a script or carries a form")
	}
	// A reload (or Back from the app) draws the same page and changes nothing.
	before := c.cookies[session.SessionCookie].Value
	again := c.get(rec.Header().Get("Location"), phone)
	if again.Code != http.StatusOK || again.Body.String() != body || len(again.Result().Cookies()) != 0 || c.cookies[session.SessionCookie].Value != before {
		t.Errorf("reload: %d, same page %v, cookies %v", again.Code, again.Body.String() == body, again.Result().Cookies())
	}

	for _, rd := range []string{"", "https://evil.example.net/", "https://example.com/", "javascript:alert(1)", "//evil.net/"} {
		c, rec := passkeySignIn(t, srv, a, rd)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != srv.cfg.PublicURL+"/welcome" {
			t.Errorf("rd %q: %d to %q, want the signed-in page", rd, rec.Code, rec.Header().Get("Location"))
			continue
		}
		if !hasNotice(c.get("/welcome", nil).Body.String()) {
			t.Errorf("rd %q: the signed-in page lacks the notice", rd)
		}
	}
}

// The stop validates its destination afresh: a refused rd goes to the
// signed-in page and is never Continue's link.
func TestSignedInStopValidatesTheDestination(t *testing.T) {
	srv, sender := pkServer(t, nil)
	setForm(t, srv, staffHarnessGroup, "first.last")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "smithteam@example.com", nil)
	for _, rd := range []string{"", "https://evil.example.net/", "https://example.com/", "javascript:alert(1)", "//evil.net/", "https://app.example.com.evil.net/"} {
		rec := c.get(signedInPath+"?rd="+url.QueryEscape(rd), nil)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != srv.cfg.PublicURL+"/welcome" {
			t.Errorf("rd %q: %d to %q, want the signed-in page", rd, rec.Code, rec.Header().Get("Location"))
		}
	}
}

// Without a session the stop sends the browser to sign in, carrying the
// destination. A session whose address has no notice (an address in the
// form, an administrator's, a card's, or an alias after the form was
// removed) goes straight to the destination.
func TestSignedInStopWithoutANotice(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	setForm(t, srv, staffHarnessGroup, "first.last")
	target := signedInPath + "?rd=" + url.QueryEscape(appRD)

	rec := newClient(t, srv.Handler()).get(target, nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != srv.loginURL(appRD) {
		t.Errorf("no session: %d to %q, want the sign-in page", rec.Code, rec.Header().Get("Location"))
	}
	for _, addr := range []string{"first.last@example.com", "admin@example.com"} {
		c := newClient(t, srv.Handler())
		loginAs(t, c, sender, addr, nil)
		if rec := c.get(target, nil); rec.Code != http.StatusFound || rec.Header().Get("Location") != appRD {
			t.Errorf("%s: %d to %q, want straight on", addr, rec.Code, rec.Header().Get("Location"))
		}
	}
	card := newClient(t, srv.Handler())
	card.scan(mintCardAs(t, srv, "Warehouse", staffHarnessApp, "user"))
	if rec := card.get(target, nil); rec.Code != http.StatusFound || rec.Header().Get("Location") != appRD {
		t.Errorf("card: %d to %q, want straight on", rec.Code, rec.Header().Get("Location"))
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "smithteam@example.com", nil)
	if rec := c.get(target, nil); rec.Code != http.StatusOK {
		t.Fatalf("alias: %d, want the stop", rec.Code)
	}
	setForm(t, srv, staffHarnessGroup, "")
	if rec := c.get(target, nil); rec.Code != http.StatusFound || rec.Header().Get("Location") != appRD {
		t.Errorf("after the form was removed: %d to %q, want straight on", rec.Code, rec.Header().Get("Location"))
	}
}

// A passkey for an address in the form, and an administrator's passkey for
// an address that is not, go straight to the destination.
func TestPasskeyStopOnlyForAnAliasThatIsNotAnAdministrator(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	setForm(t, srv, staffHarnessGroup, "first.last")
	for _, addr := range []string{"first.last@example.com", "admin@example.com"} {
		a, _ := addPasskeyFromPage(t, srv, sender, addr)
		_, rec := passkeySignIn(t, srv, a, appRD)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != appRD {
			t.Errorf("%s: %d to %q, want straight to the destination", addr, rec.Code, rec.Header().Get("Location"))
		}
	}
}

// After an emailed code on a phone, an alias is offered no passkey and goes
// straight on; an address in the form and an administrator's alias are
// offered one as before.
func TestNoPasskeyOfferForAnAlias(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	setForm(t, srv, staffHarnessGroup, "first.last")
	c := newClient(t, srv.Handler())
	if rec := phoneSignIn(t, c, sender, "smithteam@example.com"); rec.Code != http.StatusFound || strings.Contains(rec.Body.String(), "Sign in faster") {
		t.Errorf("alias: %d, want straight on with no offer", rec.Code)
	}
	for _, addr := range []string{"first.last@example.com", "admin@example.com"} {
		c := newClient(t, srv.Handler())
		if rec := phoneSignIn(t, c, sender, addr); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Sign in faster on this phone") {
			t.Errorf("%s: %d, want the offer", addr, rec.Code)
		}
	}
}

// With the admin second step on, an administrator's alias is offered a
// passkey at the admin door as before.
func TestAdminDoorOfferUnchangedForAnAdministratorsAlias(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := pkServer(t, func(c *config.Config) { c.TOTPEnabled = true })
	setForm(t, srv, staffHarnessGroup, "first.last")
	secret := provisionTOTP(t, srv, "admin@example.com")
	start := time.Now()
	srv.now = func() time.Time { return start }
	c := newClient(t, srv.Handler())
	if rec := phoneSignIn(t, c, sender, "admin@example.com"); rec.Code != http.StatusFound {
		t.Fatalf("admin sign-in: %d", rec.Code)
	}
	door := c.get("/totp", phone).Body.String()
	code, _ := totp.GenerateCode(secret, start)
	offer := c.postWith("/totp", url.Values{"code": {code}, "csrf": {extractCSRF(t, door)}}, phone)
	if !strings.Contains(offer.Body.String(), "Sign in faster on this phone") {
		t.Fatalf("no offer at the admin door: %d", offer.Code)
	}
}

// Your passkeys shows the notice at the top for an alias, with a link to
// sign in again and come back, and shows none for an address in the form or
// an administrator's alias.
func TestYourPasskeysShowsTheNotice(t *testing.T) {
	// Standard build only: passkeys are closed in the demonstration build.
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	setForm(t, srv, staffHarnessGroup, "first.last")
	for addr, want := range map[string]bool{
		"smithteam@example.com":  true,
		"first.last@example.com": false,
		"admin@example.com":      false,
	} {
		c := newClient(t, srv.Handler())
		phoneSignIn(t, c, sender, addr)
		for _, hdr := range []map[string]string{phone, nil} {
			body := c.get("/passkeys", hdr).Body.String()
			if hasNotice(body) != want {
				t.Errorf("%s: notice shown = %v, want %v", addr, !want, want)
			}
			if want {
				if link := html.EscapeString(srv.loginURL(srv.passkeysURL())); !strings.Contains(body, `href="`+link+`"`) {
					t.Errorf("%s: the notice's link is not %s", addr, link)
				}
				if strings.Index(body, `class="sub notice"`) > strings.Index(body, "passkey-register") && strings.Contains(body, "passkey-register") {
					t.Errorf("%s: the notice is not at the top", addr)
				}
			}
		}
	}
}

// Once signed in, an administrator's alias sees no notice on the signed-in
// page. The code page treats an administrator's address as it does any
// other, so that it never shows which addresses are administrators'.
func TestAdministratorExemptionOnlyAfterSignIn(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	setForm(t, srv, staffHarnessGroup, "first.last")

	// Each request sends a code on a detached goroutine; wait for it and
	// drop it, so that it cannot land after loginAs resets the sender.
	_, adminPage := requestPage(t, srv, "admin@example.com")
	sender.code()
	sender.reset()
	_, otherPage := requestPage(t, srv, "smithteam@example.com")
	sender.code()
	sender.reset()
	if !strings.Contains(adminPage, codeNotice("example.com")) {
		t.Error("the code page treats an administrator's address differently")
	}
	if strings.Replace(adminPage, "admin@", "smithteam@", -1) != otherPage {
		t.Errorf("the code pages differ beyond the address:\n%s\n---\n%s", adminPage, otherPage)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	if body := c.get("/welcome", nil).Body.String(); strings.Contains(body, `class="sub notice"`) {
		t.Errorf("the signed-in page shows an administrator the notice:\n%s", body)
	}
	c = newClient(t, srv.Handler())
	loginAs(t, c, sender, "smithteam@example.com", nil)
	if !hasNotice(c.get("/welcome", nil).Body.String()) {
		t.Error("the signed-in page lacks the notice for an alias")
	}
}

// A card's session has no address and a guest's is not staff, so neither
// ever has the notice or the stop, even for an address that would have it.
func TestNoNoticeOrStopForACardOrAGuest(t *testing.T) {
	srv, _ := pkServer(t, nil)
	setForm(t, srv, staffHarnessGroup, "first.last")
	ctx := context.Background()
	if srv.signedInAddressNotice(ctx, "smithteam@example.com", "", appRD) == nil {
		t.Fatal("no notice for a staff alias")
	}
	for _, kind := range []string{session.KindBreakGlass, session.KindGuest} {
		if n := srv.signedInAddressNotice(ctx, "smithteam@example.com", kind, appRD); n != nil {
			t.Errorf("kind %q: notice %+v", kind, n)
		}
		if srv.addressStopAfterPasskey(ctx, "smithteam@example.com", kind, appRD) {
			t.Errorf("kind %q: the stop was due", kind)
		}
		id := &session.Identity{Email: "smithteam@example.com", Kind: kind}
		if srv.welcomeAddressNotice(ctx, id, "") != nil {
			t.Errorf("kind %q: the signed-in page has the notice", kind)
		}
	}
}

// The stop answers only a top-level navigation. Any other fetch mode (a
// sibling host's no-cors fetch) gets the same redirect to the destination
// whoever is signed in, so the answer tells another page nothing.
func TestSignedInStopOnlyForANavigation(t *testing.T) {
	srv, sender := pkServer(t, nil)
	setForm(t, srv, staffHarnessGroup, "first.last")
	target := signedInPath + "?rd=" + url.QueryEscape(appRD)
	alias := newClient(t, srv.Handler())
	loginAs(t, alias, sender, "smithteam@example.com", nil)
	match := newClient(t, srv.Handler())
	loginAs(t, match, sender, "first.last@example.com", nil)

	for _, mode := range []string{"", "navigate"} {
		hdr := map[string]string{}
		if mode != "" {
			hdr["Sec-Fetch-Mode"] = mode
		}
		if rec := alias.get(target, hdr); rec.Code != http.StatusOK || !hasNotice(rec.Body.String()) {
			t.Errorf("mode %q: alias %d, want the stop", mode, rec.Code)
		}
	}
	for _, mode := range []string{"no-cors", "cors", "same-origin", "websocket"} {
		hdr := map[string]string{"Sec-Fetch-Mode": mode, "Sec-Fetch-Site": "same-site"}
		a, m := alias.get(target, hdr), match.get(target, hdr)
		for who, rec := range map[string]*httptest.ResponseRecorder{"alias": a, "match": m} {
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != appRD {
				t.Errorf("mode %q, %s: %d to %q, want straight on", mode, who, rec.Code, rec.Header().Get("Location"))
			}
		}
		if a.Body.String() != m.Body.String() {
			t.Errorf("mode %q: the alias's and the match's answers differ", mode)
		}
	}
}

// An alias's emailed-code sign-in to an app goes straight there: the stop is
// only for a passkey sign-in, which skips the code page and its notice.
func TestAliasEmailedCodeGoesStraightToTheApp(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	setForm(t, srv, staffHarnessGroup, "first.last")
	for _, hdr := range []map[string]string{nil, phone} {
		c := newClient(t, srv.Handler())
		sender.reset()
		c.postWith("/request", url.Values{"email": {"smithteam@example.com"}, "rd": {appRD}}, hdr)
		rec := c.postWith("/verify-code", url.Values{"code": {sender.code()}, "rd": {appRD}}, hdr)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != appRD {
			t.Errorf("UA %v: %d to %q, want straight to the app", hdr, rec.Code, rec.Header().Get("Location"))
		}
	}
}
