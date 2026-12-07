//go:build e2e

package e2e

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// secureCookieKey is the session cookie's name under TLS.
const secureCookieKey = "__Secure-" + cookieKey

// sessionLines returns the reply's Set-Cookie lines for the session cookie,
// under either name. A guard that joined two Set-Cookie headers into one line
// would hide the second inside the first, so a line that names the cookie
// twice is returned twice.
func sessionLines(r reply) []string {
	var out []string
	for _, l := range append(r.setCookies(secureCookieKey), r.setCookies(cookieKey)...) {
		for range strings.Count(l, cookieKey+"=") {
			out = append(out, l)
		}
	}
	return out
}

// noSessionCookieAtApp fails if the app was given the session cookie under
// either name.
func noSessionCookieAtApp(t *testing.T, h http.Header) {
	t.Helper()
	if c := strings.Join(h["Cookie"], "; "); strings.Contains(c, cookieKey) {
		t.Errorf("the session cookie reached the app: %s", c)
	}
}

// The session cookie's names under TLS, through the guards under test. It
// runs only in the TLS-cookie step of scripts/e2e.sh, on the main pass's
// stack with the gateway started again with Secure cookies, so the roles and
// sessions the main pass gave still hold. cara@example.org holds the staff
// app's User role through her domain and the e2e app's Manager role in
// person. The main pass signed cara and dev in by emailed code and left their
// session tokens in the file E2E_TLS_SESSIONS names (tlsSessions).
//
// Until 30 June 2027 the gateway reads a cookie under the old name when there
// is none under the new one, so a person signed in before the release stays
// signed in, and moves it to the new name at the next renewal. The guards
// copy the renewal and strip the cookie under either name.
func TestSessionCookieNamesUnderTLS(t *testing.T) {
	if os.Getenv("E2E_TLS_COOKIES") == "" {
		t.Skip("runs in the TLS-cookie step of scripts/e2e.sh only")
	}
	authURL, _ := url.Parse(authHost + "/")
	app := "https://app." + domain + "/"
	m := session.NewManager([]byte(os.Getenv("E2E_SESSION_SECRET")), 10*time.Minute, 3*time.Second, "."+domain, true)
	tokens := tlsSessions(t)
	// withOldName is a browser holding value under the old name only, as
	// the release before the prefix left it.
	withOldName := func(value string) *browser {
		b := newBrowser(t)
		b.jar.SetCookies(authURL, []*http.Cookie{{Name: cookieKey, Value: value, Path: "/", Domain: domain}})
		return b
	}
	// convert gives a fresh session to email and returns its token under the
	// new name.
	convert := func(t *testing.T, email string) string {
		t.Helper()
		b := withOldName(mintOldCookie(t, m, email))
		r := b.get(app, nil)
		if h := appSees(t, r); h.Get("Remote-User") != email {
			t.Fatalf("the converted session reached the app as %q", h.Get("Remote-User"))
		}
		lines := sessionLines(r)
		if len(lines) != 1 || !strings.HasPrefix(lines[0], secureCookieKey+"=") {
			t.Fatalf("the guard gave the browser %q, want the session under %s alone", lines, secureCookieKey)
		}
		for _, attr := range []string{"; Path=/", "; Domain=" + domain, "; HttpOnly", "; Secure", "; SameSite=Lax"} {
			if !strings.Contains(lines[0], attr) {
				t.Errorf("the session cookie lacks %s: %s", attr, lines[0])
			}
		}
		tok := b.cookie("app."+domain, secureCookieKey)
		if tok == "" || strings.Contains(tok, ".") {
			t.Fatalf("the browser holds %q under %s", tok, secureCookieKey)
		}
		return tok
	}

	// An old-format cookie under the old name, from before the sessions
	// table, is converted under the new name. It skips from 30 December
	// 2026, when no old cookie can be converted (mintOldCookie).
	t.Run("a cookie under the old name from before the sessions table is converted under the new name", func(t *testing.T) {
		convert(t, "erin@example.org")
	})

	cara, dev := tokens["cara@example.org"], tokens["dev@example.net"]
	// A browser that the release before the prefix signed in.
	b := withOldName(cara)
	t.Run("a person with the old name only stays signed in, and is moved at the next renewal", func(t *testing.T) {
		h := appSees(t, b.get(app, nil))
		if h.Get("Remote-User") != "cara@example.org" {
			t.Fatalf("the old name reached the app as %q", h.Get("Remote-User"))
		}
		noSessionCookieAtApp(t, h)
		time.Sleep(4 * time.Second) // past the stack's 3s renewal interval
		r := b.get(app, nil)
		noSessionCookieAtApp(t, appSees(t, r))
		lines := sessionLines(r)
		if len(lines) != 1 || !strings.HasPrefix(lines[0], secureCookieKey+"="+cara+";") || !strings.Contains(lines[0], "Max-Age=") || strings.Contains(lines[0], "Max-Age=0") {
			t.Fatalf("the renewal reached the browser as %q, want the same token under %s alone", lines, secureCookieKey)
		}
		if len(r.setCookies("app_own")) != 1 {
			t.Errorf("the app's own Set-Cookie was lost on the renewal: %v", r.header.Values("Set-Cookie"))
		}
		if b.cookie("app."+domain, secureCookieKey) != cara {
			t.Error("the browser does not hold the session under the new name")
		}
		// Both names, one token: admitted, the app sees neither.
		noSessionCookieAtApp(t, appSees(t, b.get(app, nil)))
	})

	t.Run("the static gates copy a renewal under the new name", func(t *testing.T) {
		for _, host := range []string{"static", "person"} {
			old := withOldName(cara)
			time.Sleep(4 * time.Second)
			r := old.get("https://"+host+"."+domain+"/", nil)
			if r.status != http.StatusOK || r.header.Get("X-Reader") != "person" {
				t.Fatalf("%s with the old name: %d, X-Reader %q", host, r.status, r.header.Get("X-Reader"))
			}
			if lines := sessionLines(r); len(lines) != 1 || !strings.HasPrefix(lines[0], secureCookieKey+"="+cara+";") {
				t.Errorf("%s: the renewal reached the browser as %q", host, lines)
			}
		}
	})

	t.Run("a cookie under the old name beside the new one is ignored", func(t *testing.T) {
		bob := dev
		for _, cookie := range []string{
			cookieKey + "=" + bob + "; " + secureCookieKey + "=" + cara,
			secureCookieKey + "=" + cara + "; " + cookieKey + "=" + bob,
		} {
			h := appSees(t, newBrowser(t).get(app, map[string]string{"Cookie": "app_a=1; " + cookie + "; app_b=2"}))
			if h.Get("Remote-User") != "cara@example.org" {
				t.Errorf("%s: reached the app as %q, want cara", cookie, h.Get("Remote-User"))
			}
			noSessionCookieAtApp(t, h)
			if sent := strings.Join(h["Cookie"], "; "); !strings.Contains(sent, "app_a=1") || !strings.Contains(sent, "app_b=2") {
				t.Errorf("the app lost its own cookies: %s", sent)
			}
		}
		r := newBrowser(t).get(app, map[string]string{"Cookie": secureCookieKey + "=" + cara + "; " + secureCookieKey + "=" + bob})
		if r.status != http.StatusFound || !strings.HasPrefix(r.location(), authHost+"/login") {
			t.Errorf("two under the new name: %d to %q, want sign-in", r.status, r.location())
		}
	})

	t.Run("signing out clears both names and marks the sign-out under both", func(t *testing.T) {
		confirm := b.get(authHost+"/logout", nil)
		r := b.submit("/logout", hidden(confirm.body))
		if r.status != http.StatusFound {
			t.Fatalf("sign out: %d", r.status)
		}
		for _, name := range []string{secureCookieKey, cookieKey} {
			got := r.setCookies(name)
			if len(got) != 1 || !strings.Contains(got[0], "Max-Age=0") || !strings.Contains(got[0], "; Domain="+domain) {
				t.Errorf("%s cleared as %q", name, got)
			}
		}
		for _, name := range []string{"__Secure-vps_signed_out", "vps_signed_out"} {
			if got := r.setCookies(name); len(got) != 1 {
				t.Errorf("mark %s: %q", name, got)
			}
		}
		if b.cookie("app."+domain, secureCookieKey) != "" || b.cookie("app."+domain, cookieKey) != "" {
			t.Error("the browser still holds a session cookie")
		}
		if r := b.get(app, nil); r.status != http.StatusFound || !strings.Contains(r.location(), "/login?") {
			t.Errorf("after sign-out: %d to %q", r.status, r.location())
		}
	})
}

// tlsSessions reads the session tokens the main pass left in the file
// E2E_TLS_SESSIONS names, one address=token a line.
func tlsSessions(t *testing.T) map[string]string {
	t.Helper()
	path := os.Getenv("E2E_TLS_SESSIONS")
	if path == "" {
		t.Fatal("E2E_TLS_SESSIONS is not set; scripts/e2e.sh sets it")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the main pass left no sessions: %v", err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if who, tok, ok := strings.Cut(line, "="); ok {
			out[who] = tok
		}
	}
	for _, who := range []string{"cara@example.org", "dev@example.net"} {
		if out[who] == "" {
			t.Fatalf("no session for %s in %s", who, path)
		}
	}
	return out
}
