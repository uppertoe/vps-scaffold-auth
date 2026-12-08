package server

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// These tests take the list of routes from the source files themselves, so a
// route added later is covered without anyone remembering to add it here.

var rePostRoute = regexp.MustCompile(`"POST (/[^"]*)"`)

// postRoutes returns every POST pattern registered in file, with path
// parameters filled in with sample values.
func postRoutes(t *testing.T, file string) []string {
	t.Helper()
	src, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	fill := strings.NewReplacer("{name}", "reports", "{id}", "1", "{$}", "")
	var out []string
	for _, m := range rePostRoute.FindAllStringSubmatch(string(src), -1) {
		out = append(out, fill.Replace(m[1]))
	}
	if len(out) == 0 {
		t.Fatalf("no POST routes found in %s; has the registration style changed?", file)
	}
	return out
}

// TestEveryAdminPostRequiresCSRF signs in as an administrator and posts to
// every state-changing admin route without the form token. Each must refuse
// with the CSRF page before it acts. A route that checked something else
// first, or forgot the check, would answer differently and fail here.
func TestEveryAdminPostRequiresCSRF(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	mintCode(t, srv, "Lab 1", "reports") // so {id}=1 exists
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	c.postForm("/admin/groups", url.Values{}) // warm the session; result irrelevant

	routes := postRoutes(t, "admin.go")
	if len(routes) < 10 {
		t.Fatalf("found only %d admin POST routes; the census is not reading admin.go", len(routes))
	}
	fields := map[string]string{"name": "reports", "email": "x@example.com", "label": "x", "group": "reports"}
	for _, path := range routes {
		// Multipart, as the branding forms send it; the other handlers read
		// the same fields from either encoding.
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for k, v := range fields {
			mw.WriteField(k, v)
		}
		mw.Close()
		req := httptest.NewRequest(http.MethodPost, path, &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := c.do(req)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Invalid or expired form token") {
			t.Errorf("POST %s without a CSRF token: status %d, want the 403 CSRF refusal", path, rec.Code)
		}
	}
}

// TestEveryAdminPostRequiresSameOrigin posts to every state-changing admin
// route with a valid form token, but as a browser would from a sibling host
// or another site. Each must refuse before it acts, so a token that has
// leaked cannot be used from another page in the administrator's browser.
// The admin pages' own posts, with Origin "null" under their no-referrer
// policy or with the gateway's origin, are tested by every admin test and
// the e2e suite.
func TestEveryAdminPostRequiresSameOrigin(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	mintCode(t, srv, "Lab 1", "reports")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	csrf := adminCSRF(t, c, "/admin/groups/new")
	shapes := []map[string]string{
		{"Origin": "https://app.example.com", "Sec-Fetch-Site": "same-site"},
		{"Sec-Fetch-Site": "same-site"},
		{"Origin": "null", "Sec-Fetch-Site": "same-site"},
		{"Origin": "null", "Sec-Fetch-Site": "cross-site"},
		{"Origin": "https://evil.example.net", "Sec-Fetch-Site": "cross-site"},
		{"Origin": "https://evil.example.net"},
	}
	fields := map[string]string{"name": "reports", "email": "x@example.com", "label": "x", "group": "reports", "csrf": csrf}
	for _, path := range postRoutes(t, "admin.go") {
		for _, hdr := range shapes {
			var body bytes.Buffer
			mw := multipart.NewWriter(&body)
			for k, v := range fields {
				mw.WriteField(k, v)
			}
			mw.Close()
			req := httptest.NewRequest(http.MethodPost, path, &body)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			rec := c.do(req)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Invalid or expired form token") {
				t.Errorf("POST %s with a valid token and %v: status %d, want the 403 refusal", path, hdr, rec.Code)
			}
		}
	}
	// The same token from the gateway's own pages is accepted.
	for i, hdr := range []map[string]string{
		{"Origin": "null", "Sec-Fetch-Site": "same-origin"},
		{"Origin": "https://auth.example.com", "Sec-Fetch-Site": "same-origin"},
		{},
	} {
		form := url.Values{"csrf": {csrf}, "name": {fmt.Sprintf("census-%d", i)}}
		if rec := c.postWith("/admin/groups", form, hdr); rec.Code != http.StatusFound && rec.Code != http.StatusSeeOther {
			t.Errorf("an admin post from the gateway's own page with %v: %d, want it acted on", hdr, rec.Code)
		}
	}
}

// TestEveryPublicPostRefusesASiblingHost posts to every public POST route as
// a browser would from another host on the same site (the cookie domain's
// sibling apps), with and without an Origin header. Every route must refuse:
// the sign-in forms by the same-origin check, the break-glass activation by
// its CSRF token. None may set a session cookie. A sign-in form sends the
// signed-in visitor on instead, still without acting, and mails no code.
func TestEveryPublicPostRefusesASiblingHost(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	// Passkeys on, so their routes are reached rather than answering 404.
	srv, sender := testServerWith(t, func(c *config.Config) { c.PasskeysEnabled = true })
	var routes []string
	for _, p := range postRoutes(t, "server.go") {
		if !strings.HasPrefix(p, "/admin") {
			routes = append(routes, p)
		}
	}
	if len(routes) < 5 {
		t.Fatalf("found only %d public POST routes: %v", len(routes), routes)
	}
	shapes := []map[string]string{
		{"Origin": "https://app.example.com", "Sec-Fetch-Site": "same-site"},
		{"Sec-Fetch-Site": "same-site"},
		// iOS Safari's re-post of a sign-in page on Back.
		{"Origin": "null", "Sec-Fetch-Site": "same-site"},
		{"Origin": "https://evil.example.net", "Sec-Fetch-Site": "cross-site"},
	}
	for _, path := range routes {
		for _, hdr := range shapes {
			// A visitor who is already signed in, so a forced action has
			// something to act on.
			c := newClient(t, srv.Handler())
			loginAs(t, c, sender, "user@example.com", nil)
			before := c.cookies[session.SessionCookie].Value
			sender.reset()
			rec := c.postWith(path, url.Values{"email": {"victim@example.com"}, "code": {"000000"}}, hdr)
			// A sign-in form does not refuse a signed-in browser: it sends it
			// on to the signed-in page without acting (requireSignInOrigin,
			// the Back button after a sign-in). Every other route refuses.
			if signInForms[path] {
				if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "https://auth.example.com/") {
					t.Errorf("POST %s with %v: status %d to %q, want 303 to the signed-in page", path, hdr, rec.Code, loc)
				}
				if !noEmailSent(sender) {
					t.Errorf("POST %s with %v sent a code", path, hdr)
				}
			} else if rec.Code != http.StatusForbidden {
				t.Errorf("POST %s with %v: status %d, want 403", path, hdr, rec.Code)
			}
			for _, ck := range rec.Result().Cookies() {
				if ck.Name == session.SessionCookie {
					t.Errorf("POST %s with %v changed the session cookie", path, hdr)
				}
			}
			if after := c.cookies[session.SessionCookie]; after == nil || after.Value != before {
				t.Errorf("POST %s with %v altered the visitor's session", path, hdr)
			}
		}
	}
}

// signInForms are the routes guarded by requireSignInOrigin.
var signInForms = map[string]bool{"/request": true, "/verify-code": true, "/totp": true, "/passkey/login": true, "/resend-code": true}

// TestSecretsNeverReachTheLog runs a sign-in, a break-glass scan and the
// admin pages with the process log captured, then requires that no code,
// cookie value or card token appears in it. Addresses may appear; secrets
// may not.
func TestSecretsNeverReachTheLog(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	buf := proclogtest.Capture(t)

	srv, sender := testServer(t)
	token := mintCode(t, srv, "Lab 1", "reports")
	var secrets []string

	c := newClient(t, srv.Handler())
	sender.reset()
	c.postForm("/request", url.Values{"email": {"admin@example.com"}})
	for _, ck := range c.cookies {
		secrets = append(secrets, ck.Value) // the state cookie
	}
	code := sender.code()
	c.postForm("/verify-code", url.Values{"code": {"000000"}}) // a wrong guess is logged as an event
	c.postForm("/verify-code", url.Values{"code": {code}})
	c.get("/admin/break", nil)
	c.get("/verify", anyGuard(t, srv))
	for _, ck := range c.cookies {
		secrets = append(secrets, ck.Value) // session and CSRF
	}

	bg := newClient(t, srv.Handler())
	bg.scan(token)
	bg.scan("not-a-real-token-but-shaped-like-one")
	for _, ck := range bg.cookies {
		secrets = append(secrets, ck.Value)
	}

	secrets = append(secrets, code, token)
	logged := buf.String()
	for _, s := range secrets {
		if len(s) >= 6 && strings.Contains(logged, s) {
			t.Errorf("the log contains a secret value (%d chars, starts %q)", len(s), s[:4])
		}
	}
	if !strings.Contains(logged, "break-glass") && !strings.Contains(logged, "denied") {
		// A guard against capturing nothing: the unknown-token scan logs a line.
		t.Fatalf("captured log looks empty; the capture is not working:\n%s", logged)
	}
}
