//go:build e2e

// Package e2e tests the whole security chain: a browser, the production
// Caddy with the guard snippets from deploy/auth.caddy, the gateway image
// built from this repository, and an app that echoes what it receives. Run it
// with scripts/e2e.sh, which starts the stack and sets the environment.
//
// The unit tests prove what the gateway decides. These tests prove what the
// chain delivers: what reaches the browser, and what reaches the app. Every
// finding that escaped the unit tests before October 2026 (renewals dropped by
// Caddy, a cookie read as the wrong kind) sits at that boundary.
package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/totp"

	_ "modernc.org/sqlite"

	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

const (
	domain    = "e2e.test"
	authHost  = "https://auth." + domain
	cookieKey = "vps_auth_session"
)

var (
	addr        = envOr("E2E_ADDR", "127.0.0.1:18443")
	composeArgs = strings.Fields(envOr("E2E_COMPOSE", "docker compose -p vpsauth-e2e -f e2e/compose.yml"))
)

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// browser is a cookie-carrying client that never follows redirects, so each
// hop can be inspected, and that sends every connection to the test Caddy
// whatever the host name.
type browser struct {
	t   *testing.T
	c   *http.Client
	jar *cookiejar.Jar
}

func newBrowser(t *testing.T) *browser {
	t.Helper()
	pool := x509.NewCertPool()
	pem, err := os.ReadFile(envOr("E2E_CA", "e2e/.root.crt"))
	if err != nil {
		t.Fatalf("read Caddy's root certificate: %v", err)
	}
	pool.AppendCertsFromPEM(pem)
	jar, _ := cookiejar.New(nil)
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &browser{t: t, jar: jar, c: &http.Client{
		Jar:     jar,
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return d.DialContext(ctx, network, addr)
			},
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type reply struct {
	status int
	header http.Header
	body   string
}

func (r reply) location() string { return r.header.Get("Location") }

// setCookies returns the raw Set-Cookie lines, which the jar would hide.
func (r reply) setCookies(name string) []string {
	var out []string
	for _, l := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(l, name+"=") {
			out = append(out, l)
		}
	}
	return out
}

func (b *browser) do(method, target string, form url.Values, hdr map[string]string) reply {
	b.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, target, err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return reply{status: res.StatusCode, header: res.Header, body: string(data)}
}

func (b *browser) get(target string, hdr map[string]string) reply {
	return b.do(http.MethodGet, target, nil, hdr)
}

// submit posts a form from the gateway's own page, with the headers a
// same-origin navigation sends under the page's no-referrer policy (the
// "Origin: null" that mobile browsers send, which caused the 11 October 2026
// outage when it was refused).
func (b *browser) submit(path string, form url.Values) reply {
	return b.do(http.MethodPost, authHost+path, form, map[string]string{
		"Origin": "null", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate",
	})
}

func (b *browser) cookie(host, name string) string {
	u, _ := url.Parse("https://" + host + "/")
	for _, c := range b.jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func (b *browser) setCookie(host, name, value string) {
	u, _ := url.Parse("https://" + host + "/")
	b.jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
}

// oldCookieIssued is when the old-format cookies these tests mint claim to
// have been issued: an hour before the gateway's legacyCutoff (30 November
// 2026 12:00 UTC), since the gateway refuses an old cookie issued later as a
// forgery. Each is minted as a build before the sessions table did, for
// oldCookieTTL (the longest lifetime a genuine one could hold), so it
// expires at oldCookieIssued plus oldCookieTTL, 30 December 2026 11:00 UTC.
// No old cookie can be converted after that, so the tests that need one skip
// from then until the conversion is removed after 6 January 2027.
var oldCookieIssued = time.Date(2026, time.November, 30, 11, 0, 0, 0, time.UTC)

const oldCookieTTL = 720 * time.Hour

// mintOldCookie is an old-format session cookie for email, signed in an
// hour before oldCookieIssued, as the gateway's legacy conversion accepts.
func mintOldCookie(t *testing.T, m *session.Manager, email string) string {
	t.Helper()
	if time.Now().Add(15 * time.Minute).After(oldCookieIssued.Add(oldCookieTTL)) {
		t.Skip("no old-format cookie can be converted after 30 December 2026 11:00 UTC; remove this test with the conversion, after 6 January 2027")
	}
	v, err := m.EncodeLegacySession(session.Identity{Email: email, Groups: "user", Iat: oldCookieIssued.Unix(), Auth: oldCookieIssued.Add(-time.Hour).Unix(), TTL: int64(oldCookieTTL.Seconds())}, oldCookieIssued.Add(oldCookieTTL))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

var reHidden = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// hidden returns the hidden fields of the forms on a page, as a browser would
// submit them.
func hidden(page string) url.Values {
	v := url.Values{}
	for _, m := range reHidden.FindAllStringSubmatch(page, -1) {
		v.Set(m[1], html.UnescapeString(m[2]))
	}
	return v
}

// appSees parses the echo app's reply into the request headers the app was
// given.
func appSees(t *testing.T, r reply) http.Header {
	t.Helper()
	if r.status != http.StatusOK || !strings.Contains(r.body, "Hostname:") {
		t.Fatalf("expected the echo app, got %d: %.300s", r.status, r.body)
	}
	h := http.Header{}
	for _, line := range strings.Split(r.body, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ": "); ok {
			h.Add(k, v)
		}
	}
	return h
}

// --- reading the stack ---

func compose(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command(composeArgs[0], append(composeArgs[1:], args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %v\n%s", cmd.Args, err, out)
	}
	return string(out)
}

// codeFor waits for the code most recently mailed to addr, read from the
// gateway's log (the test stack uses the log mail backend).
func codeFor(t *testing.T, addr string, after int) (string, int) {
	t.Helper()
	re := regexp.MustCompile(`"to":"` + regexp.QuoteMeta(addr) + `","subject":"(\d+) is your sign-in code"`)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		logs := compose(t, "logs", "--no-log-prefix", "auth")
		if all := re.FindAllStringSubmatch(logs, -1); len(all) > after {
			return all[len(all)-1][1], len(all)
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("no code mailed to %s", addr)
	return "", 0
}

// codesTo counts the sign-in codes mailed to addr so far, the count codeFor
// waits to pass. Other mail to the address, such as the notice that an
// authenticator was set up, is not counted.
func codesTo(t *testing.T, addr string) int {
	re := regexp.MustCompile(`"to":"` + regexp.QuoteMeta(addr) + `","subject":"\d+ is your sign-in code"`)
	return len(re.FindAllString(compose(t, "logs", "--no-log-prefix", "auth"), -1))
}

func mailsTo(t *testing.T, addr string) int {
	re := regexp.MustCompile(`"to":"` + regexp.QuoteMeta(addr) + `","subject":`)
	return len(re.FindAllString(compose(t, "logs", "--no-log-prefix", "auth"), -1))
}

// --- flows ---

// startAt requests a protected page without a session and follows the
// gateway to its sign-in page, returning that page.
func (b *browser) startAt(target string) reply {
	b.t.Helper()
	r := b.get(target, nil)
	if r.status != http.StatusFound || !strings.HasPrefix(r.location(), authHost+"/login?") {
		b.t.Fatalf("GET %s without a session: %d to %q, want a redirect to sign in", target, r.status, r.location())
	}
	page := b.get(r.location(), nil)
	if page.status != http.StatusOK {
		b.t.Fatalf("sign-in page: %d", page.status)
	}
	return page
}

// requestCode submits the email step from a sign-in page.
func (b *browser) requestCode(login reply, email string, remember bool) reply {
	b.t.Helper()
	form := hidden(login.body)
	form.Set("email", email)
	if remember {
		form.Set("remember", "1")
	}
	return b.submit("/request", form)
}

// signIn goes from a protected page to that page, signed in, and returns the
// final redirect's reply (the hop that sets the session).
func (b *browser) signIn(target, email string) reply {
	b.t.Helper()
	before := codesTo(b.t, email)
	codePage := b.requestCode(b.startAt(target), email, false)
	if codePage.status != http.StatusOK {
		b.t.Fatalf("request a code for %s: %d", email, codePage.status)
	}
	code, _ := codeFor(b.t, email, before)
	form := hidden(codePage.body)
	form.Set("code", code)
	r := b.submit("/verify-code", form)
	if r.status != http.StatusFound {
		b.t.Fatalf("enter the code for %s: %d: %.300s", email, r.status, r.body)
	}
	return r
}

// scan does what a person does with a card: opens its address, then presses
// the button on the page.
func (b *browser) scan(t *testing.T, token string) {
	t.Helper()
	page := b.get(authHost+"/break/"+token, nil)
	if page.status != http.StatusOK {
		t.Fatalf("open the card's address: %d", page.status)
	}
	if r := b.submit("/break", hidden(page.body)); r.status != http.StatusFound {
		t.Fatalf("press the card's button: %d: %.300s", r.status, r.body)
	}
}

// cardTokens reads each card's code, as its printed QR code carries it, from
// a copy of the gateway's database, opened with the data key this run made.
// Nothing in the gateway shows a card's code except its printed drawing.
func cardTokens(t *testing.T, labels ...string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	compose(t, "cp", "auth:/data/.", dir)
	db, err := sql.Open("sqlite", filepath.Join(dir, "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key, err := hex.DecodeString(os.Getenv("E2E_DATA_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.New(key)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, l := range labels {
		var enc string
		if err := db.QueryRow(`SELECT token_enc FROM break_glass_codes WHERE label = ?`, l).Scan(&enc); err != nil {
			t.Fatalf("read the card %s: %v", l, err)
		}
		if out[l], err = box.Open(enc); err != nil {
			t.Fatalf("open the card %s: %v", l, err)
		}
	}
	return out
}

// --- the chain ---

// fetchFrom runs busybox wget inside a stack container and returns its
// combined output, which shows the HTTP status line for any answer and a
// connection error for none.
func fetchFrom(t *testing.T, service, target string, hdr ...string) string {
	t.Helper()
	args := append(composeArgs[1:], "exec", "-T", service, "wget", "-S", "-q", "-O", "/dev/null", "-T", "3")
	for _, h := range hdr {
		args = append(args, "--header", h)
	}
	out, _ := exec.Command(composeArgs[0], append(args, target)...).CombinedOutput()
	return string(out)
}

// An app on its members network reaches the members endpoint and nothing
// else of the gateway's: the public listener, by either name, closes the
// connection unanswered. Caddy, on the gateway's other network, cannot reach
// the members endpoint at all. No administrator has approved the reader's
// pair, so the endpoint refuses the read.
func TestMembersNetworkReachesOnlyTheMembersEndpoint(t *testing.T) {
	const token = "Authorization: Bearer e2e-reader-token-0123456789abcdefghij"
	if out := fetchFrom(t, "reader", "http://auth-members:8081/v1/groups/staff/members", token); !strings.Contains(out, "HTTP/1.1 403") {
		t.Fatalf("the reader did not reach the members endpoint, or an unapproved read was not refused:\n%s", out)
	}
	for _, target := range []string{"http://auth-members:8080/healthz", "http://auth:8080/healthz"} {
		if out := fetchFrom(t, "reader", target); strings.Contains(out, "HTTP/1.1 ") {
			t.Errorf("the reader reached the public listener at %s:\n%s", target, out)
		}
	}
	if out := fetchFrom(t, "caddy", "http://auth:8081/v1/groups/staff/members", token); strings.Contains(out, "HTTP/1.1 ") {
		t.Errorf("Caddy's network reached the members endpoint:\n%s", out)
	}
	if out := fetchFrom(t, "caddy", "http://auth:8080/healthz"); !strings.Contains(out, "HTTP/1.1 200") {
		t.Errorf("Caddy could not reach the public listener:\n%s", out)
	}
}

func TestChain(t *testing.T) {
	if networkPass() {
		t.Skip("runs in the main pass only; see TestNetworkGates")
	}
	// The order matters: later steps build on sessions made earlier, and the
	// rate-limit step spends the client IP's allowance, so it runs last.
	alice := newBrowser(t) // a member of staff at example.org

	t.Run("an unauthenticated request is sent to sign in, with its destination", func(t *testing.T) {
		r := newBrowser(t).get("https://app."+domain+"/secret?q=1", nil)
		want := authHost + "/login?rd=" + url.QueryEscape("https://app."+domain+"/secret?q=1")
		// The role guard's hint follows; see roleLoginHint.
		if r.status != http.StatusFound || !strings.HasPrefix(r.location(), want+"&") {
			t.Fatalf("got %d to %q, want 302 to %q and the guard's hint", r.status, r.location(), want)
		}
	})

	t.Run("forged forwarding headers do not change the destination", func(t *testing.T) {
		r := newBrowser(t).get("https://app."+domain+"/x", map[string]string{
			"X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http", "X-Forwarded-Uri": "/stolen",
		})
		if !strings.Contains(r.location(), url.QueryEscape("https://app."+domain+"/x")) {
			t.Fatalf("destination taken from forged headers: %q", r.location())
		}
	})

	t.Run("forged identity and rule headers do not admit a visitor with no session", func(t *testing.T) {
		forged := withUnderscores(map[string]string{
			"Remote-User": "boss@admins.example", "Remote-Email": "boss@admins.example",
			"Remote-Groups": "admin", "Remote-Roles": "admin", "X-Auth-App": "e2e-open",
			"Remote-Reader": "person", "X-Reader": "person", "Remote-Name": "Boss",
			"Remote-Assertion": forgedAssertion, "Remote-Assertion-ML-DSA-87": forgedMLDSAAssertion,
			"X-Auth-Role": "admin", "X-Auth-Require": "person",
			"Remote-Team": "other", "Remote-Tenant": "other",
		})
		for _, host := range []string{"app", "reports", "roles"} {
			r := newBrowser(t).get("https://"+host+"."+domain+"/", forged)
			if r.status != http.StatusFound || !strings.Contains(r.location(), "/login?") {
				t.Errorf("%s with forged headers: %d to %q", host, r.status, r.location())
			}
		}
		// A public route admits everyone, so what matters is that the app is
		// not handed the forged identity (strip_public).
		for _, target := range []string{"https://public." + domain + "/", "https://mixed." + domain + "/webhooks/x"} {
			h := appSees(t, newBrowser(t).get(target, forged))
			for _, k := range []string{"Remote-User", "Remote-Email", "Remote-Groups", "Remote-Roles", "Remote-Reader", "Remote-Name", "X-Reader", "X-Auth-App", "X-Auth-Role", "X-Auth-Require", "Remote-Team", "Remote-Tenant"} {
				if v := h.Get(k); v != "" {
					t.Errorf("%s handed the app a forged %s: %q", target, k, v)
				}
			}
			appGotNoAssertion(t, target+" with a forged assertion", h)
		}
	})

	boss := newBrowser(t) // an administrator at a domain no role is given to

	var secret string // boss's authenticator, set up at the door

	t.Run("the first administrator sets up an authenticator with TOTP_SETUP_CODE", func(t *testing.T) {
		secret = setUpAtDoor(t, newBrowser(t), "boss@admins.example", os.Getenv("E2E_TOTP_SETUP_CODE"))
	})

	t.Run("an administrator signs in like staff and takes the second step at the admin door", func(t *testing.T) {
		if secret == "" {
			t.Skip("no authenticator was set up")
		}
		before := codesTo(t, "boss@admins.example")
		codePage := boss.requestCode(boss.startAt("https://roles."+domain+"/"), "boss@admins.example", false)
		code, _ := codeFor(t, "boss@admins.example", before)
		form := hidden(codePage.body)
		form.Set("code", code)
		if r := boss.submit("/verify-code", form); r.status != http.StatusFound {
			t.Fatalf("after the email code an admin got %d, want 302 straight on", r.status)
		}
		// The admin pages send the administrator to the admin door.
		r := boss.get(authHost+"/admin/", nil)
		if !strings.HasPrefix(r.location(), authHost+"/totp?rd=") {
			t.Fatalf("admin pages before the second step: %d to %q, want the admin door", r.status, r.location())
		}
		step := boss.get(r.location(), nil)
		if step.status != http.StatusOK || !strings.Contains(step.body, `action="/totp"`) {
			t.Fatalf("the admin door: %d", step.status)
		}
		wrong := hidden(step.body)
		wrong.Set("code", "000000")
		if r := boss.submit("/totp", wrong); r.status != http.StatusUnauthorized {
			t.Errorf("a wrong authenticator code: %d", r.status)
		}
		// Not the code the setup just used, which the replay guard refuses.
		otpCode, err := totp.GenerateCode(secret, time.Now().Add(30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		right := hidden(step.body)
		right.Set("code", otpCode)
		// On a computer off the listed networks, the door offers an admin
		// passkey held by the computer; "Not now" leads to the admin pages.
		offer := boss.submit("/totp", right)
		if offer.status != http.StatusOK || !strings.Contains(offer.body, "Sign in faster on this computer") ||
			!strings.Contains(offer.body, `data-device="computer"`) ||
			!strings.Contains(offer.body, `href="`+authHost+`/admin/" id="passkey-skip"`) {
			t.Fatalf("the right authenticator code: %d, want the computer's admin passkey offer: %.300s", offer.status, offer.body)
		}
		if r := boss.get(authHost+"/admin/", nil); r.status != http.StatusOK {
			t.Fatalf("admin pages after the second step: %d", r.status)
		}
	})

	t.Run("a second administrator sets up an authenticator with a setup code", func(t *testing.T) {
		page := boss.get(authHost+"/admin/totp", nil)
		form := url.Values{"csrf": {hidden(page.body).Get("csrf")}, "email": {"deputy@admins.example"}}
		r := boss.do(http.MethodPost, authHost+"/admin/totp/code", form, map[string]string{"Origin": authHost, "Sec-Fetch-Site": "same-origin"})
		m := regexp.MustCompile(`<p class="totp-code">([0-9A-Z-]+)</p>`).FindStringSubmatch(r.body)
		if r.status != http.StatusOK || m == nil {
			t.Fatalf("create a setup code: %d: %.300s", r.status, r.body)
		}
		if strings.Contains(r.body, "otpauth") || strings.Contains(r.body, `class="totp-qr"`) {
			t.Fatal("the issuing administrator was shown a secret")
		}
		setUpAtDoor(t, newBrowser(t), "deputy@admins.example", m[1])
	})

	t.Run("the administrator gives the test apps' roles", func(t *testing.T) {
		page := boss.get(authHost+"/admin/groups/new", nil)
		csrf := hidden(page.body).Get("csrf")
		if csrf == "" {
			t.Fatalf("no form token on the new-group page (%d)", page.status)
		}
		admin := func(path string, form url.Values) reply {
			form.Set("csrf", csrf)
			return boss.do(http.MethodPost, authHost+path, form, map[string]string{"Origin": authHost, "Sec-Fetch-Site": "same-origin"})
		}
		if r := admin("/admin/groups", url.Values{"from": {"new"}, "kind": {"domain"}, "label": {"Department"}, "domains": {"example.org example.net"}}); r.status >= 400 {
			t.Fatalf("create the domain group: %d: %.300s", r.status, r.body)
		}
		if r := admin("/admin/groups", url.Values{"name": {"reports"}, "label": {"Reports"}}); r.status >= 400 {
			t.Fatalf("create the list: %d", r.status)
		}
		for app, holder := range map[string]string{
			"e2e-app":     "give|user|domain_group|department|0",
			"e2e-open":    "give|user|guests||0",
			"e2e-reports": "give|user|list|reports|0",
		} {
			if r := admin("/admin/apps/"+app+"/save", url.Values{"c": {holder}}); r.status != http.StatusFound {
				t.Fatalf("give %s: %d: %.300s", app, r.status, r.body)
			}
		}
		// Without the token a change is refused.
		bare := boss.do(http.MethodPost, authHost+"/admin/groups", url.Values{"name": {"sneaky"}}, map[string]string{"Origin": authHost, "Sec-Fetch-Site": "same-origin"})
		if bare.status != http.StatusForbidden {
			t.Errorf("admin change without a form token: %d", bare.status)
		}
		// An administrator at a domain the role is not given to is refused.
		if r := boss.get("https://app."+domain+"/", nil); !strings.HasPrefix(r.location(), authHost+"/denied?") {
			t.Errorf("off-domain admin at the staff app: %d to %q", r.status, r.location())
		}
	})

	t.Run("signing in lands on the app with the gateway's identity only", func(t *testing.T) {
		final := alice.signIn("https://app."+domain+"/after", "alice@example.org")
		if final.location() != "https://app."+domain+"/after" {
			t.Fatalf("landed on %q", final.location())
		}
		sc := final.setCookies(cookieKey)
		if len(sc) != 1 {
			t.Fatalf("session Set-Cookie lines: %v", sc)
		}
		for _, attr := range []string{"Domain=" + domain, "HttpOnly", "SameSite=Lax", "Path=/"} {
			if !strings.Contains(sc[0], attr) {
				t.Errorf("session cookie lacks %s: %s", attr, sc[0])
			}
		}
		alice.setCookie("app."+domain, "app_own", "kept")
		h := appSees(t, alice.get("https://app."+domain+"/after", withUnderscores(map[string]string{
			"Remote-User": "boss@admins.example", "Remote-Groups": "admin", "X-Auth-App": "e2e-reports",
			"Remote-Roles": "admin", "Remote-Name": "Forged Name", "Remote-Assertion": forgedAssertion, "Remote-Assertion-ML-DSA-87": forgedMLDSAAssertion,
		})))
		if got := h.Get("Remote-User"); got != "alice@example.org" {
			t.Errorf("app saw Remote-User %q", h["Remote-User"])
		}
		// The app receives the gateway's assertion of the same identity, and
		// never the client's.
		appGotAssertion(t, "alice at the app, with a forged assertion", h, "e2e-app", "person")
		// The app sees the gateway's Remote-Roles only, never the client's.
		if got := h["Remote-Roles"]; len(got) != 1 || got[0] != "user" {
			t.Errorf("app saw Remote-Roles %q, want exactly [user]", got)
		}
		if got := h.Get("Remote-Groups"); got != "" {
			t.Errorf("app saw Remote-Groups %q, want none", got)
		}
		if got := h.Get("Remote-Name"); got != "" {
			t.Errorf("app saw Remote-Name %q, want none", got)
		}
		cookies := strings.Join(h["Cookie"], "; ")
		if strings.Contains(cookies, cookieKey) {
			t.Errorf("the session cookie reached the app: %s", cookies)
		}
		if !strings.Contains(cookies, "app_own=kept") {
			t.Errorf("the app's own cookie was lost: %q", cookies)
		}
	})

	t.Run("the sign-in pages carry their security headers through Caddy", func(t *testing.T) {
		r := newBrowser(t).get(authHost+"/login", nil)
		for k, want := range map[string]string{
			"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
			"Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
		} {
			if got := r.header.Get(k); got != want {
				t.Errorf("%s = %q, want %q", k, got, want)
			}
		}
		// Passkeys are on in this stack, so the sign-in page may run exactly one
		// script, named by its full address on this host. A page with no
		// passkey ceremony runs none.
		if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.HasSuffix(csp, "; script-src "+authHost+"/passkey.js") || strings.Count(csp, "script-src") != 1 || strings.Contains(csp, "script-src 'self'") {
			t.Errorf("sign-in page Content-Security-Policy = %q", csp)
		}
		if csp := newBrowser(t).get(authHost+"/logout", nil).header.Get("Content-Security-Policy"); strings.Contains(csp, "script-src") {
			t.Errorf("a page with no passkey ceremony allows scripts: %q", csp)
		}
	})

	t.Run("the cookie given to anyone who asks for a code is not a session", func(t *testing.T) {
		mallory := newBrowser(t)
		mallory.requestCode(mallory.startAt("https://app."+domain+"/"), "alice@example.org", false)
		state := mallory.cookie("auth."+domain, "vps_auth_state")
		if state == "" {
			t.Fatal("no state cookie was set")
		}
		r := newBrowser(t).get("https://app."+domain+"/", map[string]string{"Cookie": cookieKey + "=" + state})
		if r.status != http.StatusFound || !strings.Contains(r.location(), "/login?") {
			t.Fatalf("a state cookie presented as a session: %d to %q", r.status, r.location())
		}
	})

	t.Run("a renewed session reaches the browser beside the app's own cookie", func(t *testing.T) {
		before := alice.cookie("app."+domain, cookieKey)
		time.Sleep(4 * time.Second) // past the stack's 3s renewal interval
		r := alice.get("https://app."+domain+"/", nil)
		appSees(t, r)
		if len(r.setCookies(cookieKey)) != 1 {
			t.Fatalf("no renewed session cookie reached the browser; Set-Cookie: %v", r.header.Values("Set-Cookie"))
		}
		if len(r.setCookies("app_own")) != 1 {
			t.Errorf("the app's own Set-Cookie was lost on a renewal: %v", r.header.Values("Set-Cookie"))
		}
		// The session keeps its token; the renewal sends the cookie again
		// with a fresh lifetime, which the browser keeps.
		if sc := r.setCookies(cookieKey)[0]; !strings.Contains(sc, "Max-Age=") || strings.Contains(sc, "Max-Age=0") {
			t.Errorf("the renewed cookie carries no lifetime: %q", sc)
		}
		if after := alice.cookie("app."+domain, cookieKey); after == "" || after != before {
			t.Errorf("the browser's session cookie changed or was lost at renewal")
		}
	})

	t.Run("a session cookie from before the sessions table is converted, and the browser keeps the new one", func(t *testing.T) {
		// The cookie every earlier release issued: the whole identity in a
		// signed envelope. Upgrading must sign nobody out.
		m := session.NewManager([]byte(os.Getenv("E2E_SESSION_SECRET")), 10*time.Minute, 3*time.Second, "."+domain, false)
		old := mintOldCookie(t, m, "alice@example.org")
		b := newBrowser(t)
		u, _ := url.Parse(authHost + "/")
		b.jar.SetCookies(u, []*http.Cookie{{Name: cookieKey, Value: old, Path: "/", Domain: domain}})
		r := b.get("https://app."+domain+"/", nil)
		if h := appSees(t, r); h.Get("Remote-User") != "alice@example.org" {
			t.Fatalf("the converted session reached the app as %q", h.Get("Remote-User"))
		}
		if sc := r.setCookies(cookieKey); len(sc) != 1 || strings.Contains(strings.SplitN(strings.TrimPrefix(sc[0], cookieKey+"="), ";", 2)[0], ".") {
			t.Fatalf("the converted session's cookie did not reach the browser: %v", r.header.Values("Set-Cookie"))
		}
		if now := b.cookie("app."+domain, cookieKey); now == old || now == "" {
			t.Fatal("the browser still holds the old cookie")
		}
		appSees(t, b.get("https://app."+domain+"/", nil))
	})

	t.Run("a session from before the release that is no longer staff carries over as a guest's", func(t *testing.T) {
		// As on a guest-only server under ALLOWED_EMAIL_DOMAINS=*: a staff session of an
		// address at no staff domain, begun before this gateway first ran.
		// It is not signed out: it becomes a guest's, reaching the public app
		// with the guests' role and nothing else.
		m := session.NewManager([]byte(os.Getenv("E2E_SESSION_SECRET")), 10*time.Minute, 3*time.Second, "."+domain, false)
		old := mintOldCookie(t, m, "member.of.public@outside.example")
		b := newBrowser(t)
		u, _ := url.Parse(authHost + "/")
		b.jar.SetCookies(u, []*http.Cookie{{Name: cookieKey, Value: old, Path: "/", Domain: domain}})
		h := appSees(t, b.get("https://open."+domain+"/", nil))
		if h.Get("Remote-User") != "member.of.public@outside.example" || h.Get("Remote-Roles") != "user" {
			t.Fatalf("the carried-over session reached the public app as %q with %q", h.Get("Remote-User"), h.Get("Remote-Roles"))
		}
		for _, host := range []string{"app", "reports", "roles"} {
			if r := b.get("https://"+host+"."+domain+"/", nil); !strings.HasPrefix(r.location(), authHost+"/denied?") {
				t.Errorf("the carried-over guest at %s: %d to %q", host, r.status, r.location())
			}
		}
		if r := b.get(authHost+"/sessions", nil); r.status != http.StatusOK {
			t.Errorf("the guest's Your sessions: %d", r.status)
		}
	})

	t.Run("each guard admits and refuses as its rule says", func(t *testing.T) {
		admitted := map[string]bool{
			"app": true, "public": true, "mixed": true, "open": true,
			"reports": false, "broken": false,
		}
		for host, want := range admitted {
			r := alice.get("https://"+host+"."+domain+"/", nil)
			if want {
				appSees(t, r)
				continue
			}
			if r.status != http.StatusFound || !strings.HasPrefix(r.location(), authHost+"/denied?") {
				t.Errorf("%s: %d to %q, want the no-access page", host, r.status, r.location())
			}
		}
		// The session survives a refusal.
		appSees(t, alice.get("https://app."+domain+"/", nil))
	})

	t.Run("each decision is logged, without the person's address", func(t *testing.T) {
		// LOG_DECISIONS=all in e2e/compose.yml: alice's admissions and
		// refusals above are each a JSON record that names her by a hash.
		allow, deny := 0, 0
		for _, line := range strings.Split(compose(t, "logs", "--no-log-prefix", "auth"), "\n") {
			var rec map[string]any
			if json.Unmarshal([]byte(line), &rec) != nil || rec["msg"] != "decision" {
				continue
			}
			if strings.Contains(line, "alice") || strings.Contains(line, "@") {
				t.Errorf("a decision record names an address: %s", line)
			}
			if rec["reader"] != "person" || rec["subject"] == "" {
				continue
			}
			switch {
			case rec["decision"] == "allow" && rec["app"] == "e2e-app" && rec["reason"] == "role":
				allow++
			case rec["decision"] == "deny" && rec["reason"] == "no_role":
				deny++
			}
		}
		if allow == 0 || deny == 0 {
			t.Errorf("%d admissions and %d refusals of a person logged, want some of each", allow, deny)
		}
	})

	t.Run("a guarded site that names no gateway admits nobody", func(t *testing.T) {
		// Only a catalogue whose auth_gate_role reads vars scaffold_gateway
		// can be tested this way; scripts/e2e.sh says which one is under test.
		if os.Getenv("E2E_GATEWAY_VAR") == "" {
			t.Skip("the catalogue under test names its gateway directly")
		}
		for _, host := range []string{"nogateway", "nogateway-gate", "nogateway-redir", "nogateway-hand"} {
			for name, b := range map[string]*browser{"signed in": alice, "nobody": newBrowser(t)} {
				r := b.get("https://"+host+"."+domain+"/", nil)
				if r.status < 500 || strings.Contains(r.body, "Hostname:") || r.location() != "" {
					t.Errorf("%s, %s: %d to %q, want a 5xx that never reaches the site", host, name, r.status, r.location())
				}
			}
		}
	})

	t.Run("a forged rule header cannot widen a guard", func(t *testing.T) {
		r := alice.get("https://reports."+domain+"/", map[string]string{"X-Auth-App": "e2e-app", "X-Auth-Role": "user"})
		if !strings.HasPrefix(r.location(), authHost+"/denied?") {
			t.Fatalf("reports with a forged rule: %d to %q", r.status, r.location())
		}
	})

	t.Run("the session cookie never reaches a public app or a public path", func(t *testing.T) {
		for _, target := range []string{"https://public." + domain + "/", "https://mixed." + domain + "/webhooks/x"} {
			h := appSees(t, alice.get(target, nil))
			if c := strings.Join(h["Cookie"], ";"); strings.Contains(c, cookieKey) {
				t.Errorf("%s received the session cookie: %s", target, c)
			}
		}
	})

	t.Run("the session cookie in odd forms admits no one and reaches no app", func(t *testing.T) {
		var token string
		for _, c := range alice.jar.Cookies(&url.URL{Scheme: "https", Host: "app." + domain}) {
			if c.Name == cookieKey {
				token = c.Value
			}
		}
		if token == "" {
			t.Fatal("alice has no session cookie")
		}
		// A fresh browser sends hand-written cookie headers, as a sibling
		// site or a script could arrange.
		odd := newBrowser(t)
		refused := map[string]string{
			"a second session cookie beside the real one": cookieKey + "=" + token + "; " + cookieKey + "=forged",
			"the real token under a name in other case":   strings.ToUpper(cookieKey) + "=" + token,
			"the real token under a lookalike name":       cookieKey + "_=" + token,
		}
		for what, cookie := range refused {
			r := odd.get("https://app."+domain+"/", map[string]string{"Cookie": cookie})
			if r.status != http.StatusFound || !strings.HasPrefix(r.location(), authHost+"/login") {
				t.Errorf("%s: %d to %q, want sign-in", what, r.status, r.location())
			}
		}
		// On a public app and a public path, every copy of the session
		// cookie is removed, under either of its names (__Secure- under
		// TLS), wherever it sits among the app's own cookies.
		for _, target := range []string{"https://public." + domain + "/", "https://mixed." + domain + "/webhooks/x"} {
			h := appSees(t, odd.get(target, map[string]string{
				"Cookie": "__Secure-" + cookieKey + "=" + token + "; app_a=1; " + cookieKey + "=" + token + "; app_b=2; " + cookieKey + "=second; __Secure-" + cookieKey + "=third",
			}))
			sent := strings.Join(h["Cookie"], "; ")
			if strings.Contains(sent, cookieKey+"=") {
				t.Errorf("%s received the session cookie: %s", target, sent)
			}
			if !strings.Contains(sent, "app_a=1") || !strings.Contains(sent, "app_b=2") {
				t.Errorf("%s lost the app's own cookies: %s", target, sent)
			}
		}
		// A guard strips the __Secure- name too, beside the session it
		// admits.
		h := appSees(t, alice.get("https://app."+domain+"/", map[string]string{"Cookie": "app_a=1; __Secure-" + cookieKey + "=" + token}))
		if sent := strings.Join(h["Cookie"], "; "); strings.Contains(sent, cookieKey+"=") || !strings.Contains(sent, "app_a=1") {
			t.Errorf("the guarded app received %q, want its own cookie and no session cookie", sent)
		}
	})

	t.Run("an address at the wrong domain is declined before a code is sent", func(t *testing.T) {
		b := newBrowser(t)
		before := mailsTo(t, "bob@outside.example")
		r := b.requestCode(b.startAt("https://app."+domain+"/"), "bob@outside.example", false)
		if r.status != http.StatusForbidden {
			t.Fatalf("wrong-domain request: %d", r.status)
		}
		time.Sleep(time.Second)
		if mailsTo(t, "bob@outside.example") != before {
			t.Error("a code was mailed to an address the route declines")
		}
	})

	t.Run("a stranger is sent no code where guests hold no role", func(t *testing.T) {
		// Guests hold no role in Reports, so its host is not open to them: the
		// stranger sees the ordinary code page and no mail is sent.
		b := newBrowser(t)
		before := mailsTo(t, "walker@outside.example")
		r := b.requestCode(b.startAt("https://reports."+domain+"/"), "walker@outside.example", false)
		if r.status != http.StatusOK {
			t.Fatalf("code request on a closed host: %d", r.status)
		}
		time.Sleep(time.Second)
		if mailsTo(t, "walker@outside.example") != before {
			t.Fatal("a code was mailed to a stranger on a host where guests hold no role")
		}
		form := hidden(r.body)
		form.Set("code", "00000000")
		if r := b.submit("/verify-code", form); r.status == http.StatusFound {
			t.Fatalf("a guessed code signed the stranger in: %q", r.location())
		}
		if r := b.get("https://reports."+domain+"/", nil); !strings.Contains(r.location(), "/login?") {
			t.Errorf("the stranger reached reports: %d to %q", r.status, r.location())
		}
	})

	t.Run("a guest reaches only the app open to the public", func(t *testing.T) {
		// Guests hold the public app's User role, so its host is open to them.
		g := newBrowser(t)
		g.signIn("https://open."+domain+"/", "stranger@outside.example")
		h := appSees(t, g.get("https://open."+domain+"/", nil))
		if roles := h.Get("Remote-Roles"); roles != "user" {
			t.Errorf("guest's roles = %q, want user", roles)
		}
		appGotAssertion(t, "a guest at the public app", h, "e2e-open", "person")
		for _, host := range []string{"app", "reports", "roles"} {
			r := g.get("https://"+host+"."+domain+"/", nil)
			if !strings.HasPrefix(r.location(), authHost+"/denied?") {
				t.Errorf("guest at %s: %d to %q", host, r.status, r.location())
			}
		}
		if r := g.get(authHost+"/admin/", nil); r.status != http.StatusFound || !strings.Contains(r.location(), "/denied") {
			t.Errorf("guest reached the admin pages: %d", r.status)
		}
	})

	t.Run("staff cannot open the admin pages", func(t *testing.T) {
		// Signed in but not an administrator: the no-access page, which names
		// the address, not the email page.
		r := alice.get(authHost+"/admin/", nil)
		if r.status != http.StatusFound || !strings.Contains(r.location(), "/denied") {
			t.Fatalf("staff at /admin/: %d to %q", r.status, r.location())
		}
	})

	t.Run("an admin change through Caddy reaches a session at its next request", func(t *testing.T) {
		if r := alice.get("https://reports."+domain+"/", nil); !strings.HasPrefix(r.location(), authHost+"/denied?") {
			t.Fatalf("reports before alice is on the list: %d to %q", r.status, r.location())
		}
		page := boss.get(authHost+"/admin/groups/new", nil)
		form := url.Values{"csrf": {hidden(page.body).Get("csrf")}, "email": {"alice@example.org"}}
		if r := boss.do(http.MethodPost, authHost+"/admin/groups/reports/members", form, map[string]string{"Origin": authHost, "Sec-Fetch-Site": "same-origin"}); r.status >= 400 {
			t.Fatalf("add member: %d", r.status)
		}
		// No waiting for a renewal: a membership change reaches the session
		// at its next request.
		h := appSees(t, alice.get("https://reports."+domain+"/", nil))
		if h.Get("Remote-Roles") != "user" {
			t.Errorf("alice's roles after the change = %q, want user", h.Get("Remote-Roles"))
		}
	})

	t.Run("a role guard names its app and role to the gateway and gives the app the roles", func(t *testing.T) {
		forged := withUnderscores(map[string]string{
			"X-Auth-App": "other", "X-Auth-Role": "user",
			"Remote-User": "boss@admins.example", "Remote-Roles": "editor",
			"Remote-Reader": "card", "X-Reader": "card", "Remote-Assertion": forgedAssertion, "Remote-Assertion-ML-DSA-87": forgedMLDSAAssertion,
		})
		// No session: sent to sign in as from a role guard.
		r := newBrowser(t).get("https://roles."+domain+"/", forged)
		if r.status != http.StatusFound || !strings.HasPrefix(r.location(), authHost+"/login?") || !strings.Contains(r.location(), "rqr=1") {
			t.Fatalf("role guard without a session: %d to %q, want sign-in for a role guard", r.status, r.location())
		}
		for _, host := range []string{"roles", "static", "go"} {
			if r := alice.get("https://"+host+"."+domain+"/", nil); !strings.HasPrefix(r.location(), authHost+"/denied?") {
				t.Fatalf("%s: role guard before the role is given: %d to %q", host, r.status, r.location())
			}
		}

		page := boss.get(authHost+"/admin/apps/e2e", nil)
		csrf := hidden(page.body).Get("csrf")
		if csrf == "" {
			t.Fatalf("no form token on the app's page (%d)", page.status)
		}
		saved := boss.do(http.MethodPost, authHost+"/admin/apps/e2e/save", url.Values{
			"csrf": {csrf}, "c": {"give|manager|person|alice@example.org|0", "give|manager|person|cara@example.org|0"},
		}, map[string]string{"Origin": authHost, "Sec-Fetch-Site": "same-origin"})
		if saved.status != http.StatusFound {
			t.Fatalf("give alice and cara the Manager role: %d: %.300s", saved.status, saved.body)
		}

		h := appSees(t, alice.get("https://roles."+domain+"/", forged))
		if got := h["Remote-User"]; len(got) != 1 || got[0] != "alice@example.org" {
			t.Errorf("app saw Remote-User %q", got)
		}
		if got := h["Remote-Roles"]; len(got) != 1 || got[0] != "manager" {
			t.Errorf("app saw Remote-Roles %q, want exactly [manager]", got)
		}
		appGotAssertion(t, "alice at the role guard, with forged headers", h, "e2e", "person")
		if got := h.Get("Remote-Groups"); got != "" {
			t.Errorf("app saw Remote-Groups %q, want none", got)
		}
		for _, k := range []string{"X-Auth-App", "X-Auth-Role", "Remote-Reader", "X-Reader"} {
			if v := h.Get(k); v != "" {
				t.Errorf("the client's %s reached the app: %q", k, v)
			}
		}
		if c := strings.Join(h["Cookie"], ";"); strings.Contains(c, cookieKey) {
			t.Errorf("the session cookie reached the app: %s", c)
		}
		// The guard's role is the one decided: naming the Manager role from
		// the client does not open the Editor guard.
		if r := alice.get("https://editors."+domain+"/", map[string]string{"X-Auth-Role": "manager"}); !strings.HasPrefix(r.location(), authHost+"/denied?") {
			t.Errorf("editor guard for a manager: %d to %q", r.status, r.location())
		}
	})

	t.Run("the static gates tell the browser the kind of reader, and ignore a client's say", func(t *testing.T) {
		forged := map[string]string{"X-Reader": "network", "Remote-Reader": "card", "X-Auth-Require": "", "Remote-User": ""}
		for _, host := range []string{"static", "person"} {
			r := alice.get("https://"+host+"."+domain+"/", forged)
			if r.status != http.StatusOK {
				t.Fatalf("%s for alice, who holds the Manager role: %d to %q", host, r.status, r.location())
			}
			if got := r.header.Values("X-Reader"); len(got) != 1 || got[0] != "person" {
				t.Errorf("%s: X-Reader %q, want exactly [person]", host, got)
			}
		}
		// The role guard for an app sends no X-Reader to the browser.
		if got := alice.get("https://roles."+domain+"/", nil).header.Values("X-Reader"); len(got) != 0 {
			t.Errorf("the role guard sent X-Reader %q to the browser", got)
		}
		// In front of a gateway too old to send Remote-Reader, the role gate
		// serves the page with no X-Reader, and the person gate never serves
		// the page: its 2xx matches no handler.
		page := newBrowser(t).get("https://oldstatic."+domain+"/", nil)
		if page.status != http.StatusOK || !strings.Contains(page.body, "Caddy") || len(page.header.Values("X-Reader")) != 0 {
			t.Errorf("role gate before an old gateway: %d, X-Reader %q, body %.80q", page.status, page.header.Values("X-Reader"), page.body)
		}
		closed := newBrowser(t).get("https://oldperson."+domain+"/", map[string]string{"Remote-Reader": "person"})
		if strings.Contains(closed.body, "Caddy") || len(closed.header.Values("X-Reader")) != 0 {
			t.Errorf("person gate before an old gateway served the page: %d, X-Reader %q, body %.80q", closed.status, closed.header.Values("X-Reader"), closed.body)
		}
		// No session: the person gate sends the visitor to sign in.
		if r := newBrowser(t).get("https://person."+domain+"/", map[string]string{"X-Auth-Require": "nobody"}); !strings.HasPrefix(r.location(), authHost+"/login?") {
			t.Errorf("the person gate without a session: %d to %q, want sign-in", r.status, r.location())
		}
	})

	t.Run("a card that holds a role kept for cards reaches only that role's paths", func(t *testing.T) {
		if secret == "" {
			t.Skip("no authenticator was set up")
		}
		page := boss.get(authHost+"/admin/apps/e2e-warehouse", nil)
		csrf := hidden(page.body).Get("csrf")
		if csrf == "" {
			t.Fatalf("no form token on the app's page (%d)", page.status)
		}
		post := func(path string, form url.Values) reply {
			form.Set("csrf", csrf)
			return boss.do(http.MethodPost, authHost+path, form, map[string]string{"Origin": authHost, "Sec-Fetch-Site": "same-origin"})
		}
		if r := post("/admin/apps/e2e-warehouse/save", url.Values{"c": {"give|user|domain_group|department|0"}}); r.status != http.StatusFound {
			t.Fatalf("give staff the warehouse's User role: %d: %.300s", r.status, r.body)
		}
		// The page offers no way to give the role kept for cards, and a
		// crafted form is refused at review and dropped at save.
		if strings.Contains(page.body, `id="pick-emergency"`) || !strings.Contains(page.body, "Break-glass cards only") {
			t.Error("the app's page offers the role kept for cards to people")
		}
		for name, form := range map[string]url.Values{
			"a list":   {"roles": {"emergency"}, "r.emergency": {"list:reports"}},
			"a person": {"pa.emergency": {"alice@example.org"}},
		} {
			if r := post("/admin/apps/e2e-warehouse/review", form); r.status != http.StatusBadRequest {
				t.Errorf("give the role kept for cards to %s: review %d, want 400", name, r.status)
			}
		}
		if r := post("/admin/apps/e2e-warehouse/save", url.Values{"c": {"give|emergency|person|alice@example.org|0"}}); r.status != http.StatusOK || !strings.Contains(r.body, "Nothing has been changed") {
			t.Errorf("a crafted save of the role kept for cards: %d", r.status)
		}

		form := hidden(boss.get(authHost+"/admin/break/new?app=e2e-warehouse", nil).body)
		design := regexp.MustCompile(`name="design" value="(\d+)"`).FindStringSubmatch(boss.get(authHost+"/admin/break/new", nil).body)
		if design == nil {
			t.Fatal("no design on the new-card form")
		}
		newCard := func(label, role, page string) reply {
			return post("/admin/break", url.Values{"label": {label}, "app": {"e2e-warehouse"}, "role.e2e-warehouse": {role},
				"page.e2e-warehouse": {page}, "design": {design[1]}, "csrf": {form.Get("csrf")}})
		}
		if r := newCard("E2E wrong page", "emergency", "/home"); r.status != http.StatusBadRequest {
			t.Errorf("a card with the Emergency role landing on a User page: %d, want 400", r.status)
		}
		for label, rp := range map[string][2]string{"E2E loading bay": {"emergency", "/emergency/start"}, "E2E warehouse desk": {"user", "/home"}} {
			if r := newCard(label, rp[0], rp[1]); r.status != http.StatusFound {
				t.Fatalf("create the card %s: %d: %.300s", label, r.status, r.body)
			}
		}
		tokens := cardTokens(t, "E2E loading bay", "E2E warehouse desk")
		t.Logf("read %d card codes from the database copy", len(tokens))

		card := newBrowser(t)
		card.scan(t, tokens["E2E loading bay"])
		h := appSees(t, card.get("https://warehouse."+domain+"/emergency/start", withUnderscores(map[string]string{"Remote-Assertion": forgedAssertion, "Remote-Assertion-ML-DSA-87": forgedMLDSAAssertion})))
		if got := h["Remote-Roles"]; len(got) != 1 || got[0] != "emergency" {
			t.Errorf("the app saw Remote-Roles %q for the card, want exactly [emergency]", got)
		}
		appGotAssertion(t, "a card in its own app, with a forged assertion", h, "e2e-warehouse", "card")
		for _, k := range []string{"Remote-User", "Remote-Email"} {
			if got := h.Get(k); got != "breakglass:E2E loading bay" {
				t.Errorf("the app saw %s %q for the card", k, got)
			}
		}
		for _, target := range []string{"https://warehouse." + domain + "/home", "https://app." + domain + "/", "https://roles." + domain + "/"} {
			if r := card.get(target, nil); !strings.HasPrefix(r.location(), authHost+"/denied?") {
				t.Errorf("a card with the Emergency role at %s: %d to %q, want no access", target, r.status, r.location())
			}
		}
		// A path that Caddy matches to the card's guard but a Java server
		// reads as /home is refused, encoded or not, and never reaches the app.
		for _, p := range []string{"/emergency/..;/home", "/emergency/.;/home", "/emergency/%2e%2e;/home", "/emergency/%252e%252e;/home"} {
			r := card.get("https://warehouse."+domain+p, nil)
			if !strings.HasPrefix(r.location(), authHost+"/denied?") || strings.Contains(r.body, "Hostname:") {
				t.Errorf("a card with the Emergency role at %s: %d to %q, want no access", p, r.status, r.location())
			}
		}

		desk := newBrowser(t)
		desk.scan(t, tokens["E2E warehouse desk"])
		for _, target := range []string{"https://warehouse." + domain + "/home", "https://warehouse." + domain + "/emergency/start"} {
			if got := appSees(t, desk.get(target, nil))["Remote-Roles"]; len(got) != 1 || got[0] != "user" {
				t.Errorf("a card with the User role at %s: Remote-Roles %q, want [user]", target, got)
			}
		}

		// Through the static gates: a card is a card to the role gate, and
		// the person gate refuses it, whatever the client sends.
		r := desk.get("https://warehousestatic."+domain+"/", map[string]string{"X-Reader": "person"})
		if got := r.header.Values("X-Reader"); r.status != http.StatusOK || len(got) != 1 || got[0] != "card" {
			t.Errorf("a card with the User role at the role gate: %d, X-Reader %q, want 200 and exactly [card]", r.status, got)
		}
		for _, hdr := range []map[string]string{nil, {"X-Auth-Require": ""}, {"Remote-Reader": "person"}} {
			if r := desk.get("https://warehouseperson."+domain+"/", hdr); !strings.HasPrefix(r.location(), authHost+"/denied?") {
				t.Errorf("a card at the person gate (client sent %v): %d to %q, want no access", hdr, r.status, r.location())
			}
		}

		// Staff given the User role reach the path kept for cards as well.
		if got := appSees(t, alice.get("https://warehouse."+domain+"/emergency/start", nil))["Remote-Roles"]; len(got) != 1 || got[0] != "user" {
			t.Errorf("staff at the path kept for cards: Remote-Roles %q, want [user]", got)
		}
	})

	t.Run("the role gates for a static site and a redirect admit only the role's holders", func(t *testing.T) {
		forged := map[string]string{
			"X-Auth-App": "other", "X-Auth-Role": "user",
			"Remote-User": "boss@admins.example", "Remote-Roles": "manager",
		}
		// No session, with forged headers: sent to sign in as from a role
		// guard.
		for _, target := range []string{"https://static." + domain + "/", "https://go." + domain + "/somewhere?x=1"} {
			r := newBrowser(t).get(target, forged)
			want := authHost + "/login?rd=" + url.QueryEscape(target)
			if r.status != http.StatusFound || !strings.HasPrefix(r.location(), want) || !strings.Contains(r.location(), "rqr=1") {
				t.Errorf("%s without a session: %d to %q, want sign-in for a role guard", target, r.status, r.location())
			}
		}
		// Alice holds the Manager role (given above). The static site is
		// served, and its page is not left in a shared cache; the forged
		// headers change nothing.
		r := alice.get("https://static."+domain+"/", forged)
		if r.status != http.StatusOK || !strings.Contains(r.body, "Caddy") {
			t.Errorf("static site for a holder: %d: %.200s", r.status, r.body)
		}
		if cc := r.header.Get("Cache-Control"); cc != "private, no-cache" {
			t.Errorf("static site Cache-Control = %q, want private, no-cache", cc)
		}
		// The redirect is sent on, with the path kept, as a 302 that no
		// browser caches past the gate.
		r = alice.get("https://go."+domain+"/somewhere?x=1", forged)
		if r.status != http.StatusFound || r.location() != "https://example.org/somewhere?x=1" {
			t.Errorf("redirect for a holder: %d to %q", r.status, r.location())
		}
		// A role the guard does not name, sent by the client, opens nothing:
		// the administrator, who holds no role in the app, is still refused.
		for _, host := range []string{"static", "go"} {
			if r := boss.get("https://"+host+"."+domain+"/", map[string]string{"X-Auth-Role": "user"}); !strings.HasPrefix(r.location(), authHost+"/denied?") {
				t.Errorf("%s for a person without the role: %d to %q", host, r.status, r.location())
			}
		}
	})

	t.Run("a sign-in form posted from a sibling host is refused", func(t *testing.T) {
		b := newBrowser(t)
		for _, hdr := range []map[string]string{
			{"Origin": "https://app." + domain, "Sec-Fetch-Site": "same-site"},
			{"Sec-Fetch-Site": "same-site"},
			{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
		} {
			r := b.do(http.MethodPost, authHost+"/request", url.Values{"email": {"alice@example.org"}}, hdr)
			if r.status != http.StatusForbidden {
				t.Errorf("POST /request with %v: %d", hdr, r.status)
			}
		}
	})

	t.Run("Back after signing in sends the browser on to the app without sending a code", func(t *testing.T) {
		// iPhone Safari re-sends the sign-in POST with Origin: null (the
		// history entry's empty referrer) and Sec-Fetch-Site: same-site
		// (judged against the app being left).
		back := map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
		app := "https://app." + domain + "/back?x=1"
		b := newBrowser(t)
		b.signIn(app, "back.button@example.org")
		before := codesTo(t, "back.button@example.org")
		session := b.cookie("auth."+domain, cookieKey)
		form := url.Values{"email": {"back.button@example.org"}, "rd": {app}}
		for _, path := range []string{"/request", "/verify-code"} {
			r := b.do(http.MethodPost, authHost+path, form, back)
			if r.status != http.StatusSeeOther || r.location() != app {
				t.Errorf("Back to POST %s: %d to %q, want 303 to %s", path, r.status, r.location(), app)
			}
		}
		if codesTo(t, "back.button@example.org") != before {
			t.Error("Back sent a code")
		}
		if session == "" || b.cookie("auth."+domain, cookieKey) != session {
			t.Error("Back changed the session")
		}
		// Without a session the same request is still refused.
		if r := newBrowser(t).do(http.MethodPost, authHost+"/request", form, back); r.status != http.StatusForbidden {
			t.Errorf("Back without a session: %d, want 403", r.status)
		}
	})

	t.Run("the gateway's check endpoint reveals nothing to a visitor on the public host", func(t *testing.T) {
		r := newBrowser(t).get(authHost+"/verify", map[string]string{"X-Auth-App": "e2e-app", "X-Forwarded-Host": "app." + domain})
		if r.header.Get("Remote-User") != "" || r.status == http.StatusOK {
			t.Errorf("an anonymous /verify on the public host answered %d with Remote-User %q", r.status, r.header.Get("Remote-User"))
		}
	})

	t.Run("the public host answers 404 for the check and health endpoints, and only for them", func(t *testing.T) {
		if os.Getenv("E2E_INTERNAL_404") == "" {
			t.Skip("the catalogue under test does not close /verify and /healthz on the public host")
		}
		for _, path := range []string{"/verify", "/healthz", "/healthz?x=1"} {
			if r := newBrowser(t).get(authHost+path, nil); r.status != http.StatusNotFound {
				t.Errorf("GET %s on the public host = %d, want 404", path, r.status)
			}
		}
		// A path that shares the prefix still reaches the gateway.
		if r := newBrowser(t).get(authHost+"/login", nil); r.status != http.StatusOK {
			t.Errorf("GET /login on the public host = %d, want 200", r.status)
		}
		if r := newBrowser(t).do(http.MethodPost, authHost+"/verify-code", nil, nil); r.status == http.StatusNotFound {
			t.Error("POST /verify-code on the public host = 404, want the gateway's answer")
		}
		// The guards and the health check still reach the gateway inside.
		if out := fetchFrom(t, "caddy", "http://auth:8080/healthz"); !strings.Contains(out, "HTTP/1.1 200") {
			t.Errorf("the internal /healthz did not answer 200:\n%s", out)
		}
	})

	t.Run("a passkey made on a phone signs in on its own, only on the sign-in host, until it is removed", func(t *testing.T) {
		phone := map[string]string{
			"Origin": "null", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate",
			"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
		}
		const rpID = "auth." + domain
		app := "https://app." + domain + "/"
		dataAttr := func(page, name string) []byte {
			m := regexp.MustCompile(`data-` + name + `="([^"]*)"`).FindStringSubmatch(page)
			if m == nil {
				t.Fatalf("page has no data-%s", name)
			}
			b, err := base64.RawURLEncoding.DecodeString(m[1])
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		enc := base64.RawURLEncoding.EncodeToString

		// An email code on a phone ends on the offer, served through Caddy.
		owner := newBrowser(t)
		before := codesTo(t, "carol@example.org")
		codePage := owner.requestCode(owner.startAt(app), "carol@example.org", false)
		code, _ := codeFor(t, "carol@example.org", before)
		form := hidden(codePage.body)
		form.Set("code", code)
		offer := owner.do(http.MethodPost, authHost+"/verify-code", form, phone)
		if offer.status != http.StatusOK || !strings.Contains(offer.body, "Sign in faster on this phone") {
			t.Fatalf("no passkey offer on a phone: %d", offer.status)
		}
		js := owner.get(authHost+"/passkey.js", nil)
		if js.status != http.StatusOK || !strings.HasPrefix(js.header.Get("Content-Type"), "text/javascript") || !strings.Contains(js.body, "navigator.credentials") {
			t.Fatalf("passkey.js through Caddy: %d %q", js.status, js.header.Get("Content-Type"))
		}

		a := passkeytest.New()
		reg := a.Register(rpID, authHost, dataAttr(offer.body, "challenge"), dataAttr(offer.body, "userid"))
		added := owner.do(http.MethodPost, authHost+"/passkeys/register", url.Values{
			"rd": {app}, "id": {enc(reg.CredentialID)}, "clientDataJSON": {enc(reg.ClientDataJSON)},
			"authenticatorData": {enc(reg.AuthenticatorData)}, "publicKey": {enc(reg.PublicKey)}, "publicKeyAlg": {"-7"},
		}, phone)
		if added.status != http.StatusOK || !strings.Contains(added.body, "A passkey has been added to this phone.") {
			t.Fatalf("add a passkey: %d: %.300s", added.status, added.body)
		}
		// The account holder is told by email.
		notice := regexp.MustCompile(`"to":"carol@example\.org","subject":"A passkey has been added to your account"`)
		for deadline := time.Now().Add(10 * time.Second); !notice.MatchString(compose(t, "logs", "--no-log-prefix", "auth")); time.Sleep(200 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("no email told the account holder that a passkey was added")
			}
		}

		signIn := func(b *browser, rp string) reply {
			login := b.startAt(app)
			as := a.SignIn(rp, authHost, dataAttr(login.body, "challenge"))
			return b.do(http.MethodPost, authHost+"/passkey/login", url.Values{
				"rd": {hidden(login.body).Get("rd")}, "id": {enc(as.CredentialID)}, "clientDataJSON": {enc(as.ClientDataJSON)},
				"authenticatorData": {enc(as.AuthenticatorData)}, "signature": {enc(as.Signature)}, "userHandle": {enc(as.UserHandle)},
			}, phone)
		}
		// A key scoped to the whole domain, which a sibling app could ask for,
		// is refused.
		if r := signIn(newBrowser(t), domain); r.status == http.StatusFound {
			t.Fatal("a ceremony for the whole domain signed in")
		}
		other := newBrowser(t)
		if r := signIn(other, rpID); r.status != http.StatusFound || r.location() != app {
			t.Fatalf("passkey sign-in: %d to %q: %.300s", r.status, r.location(), r.body)
		}
		if h := appSees(t, other.get(app, nil)); h.Get("Remote-User") != "carol@example.org" {
			t.Fatalf("the app sees %q after a passkey sign-in", h.Get("Remote-User"))
		}

		// The owner removes the passkey; the session it started ends at its
		// next renewal (SESSION_RENEW_AFTER is 3s here).
		list := owner.get(authHost+"/passkeys", phone)
		action := regexp.MustCompile(`action="(/passkeys/\d+/remove)"`).FindStringSubmatch(list.body)
		if action == nil {
			t.Fatalf("the passkeys page lists no passkey: %.300s", list.body)
		}
		if r := owner.do(http.MethodPost, authHost+action[1], hidden(list.body), phone); r.status != http.StatusFound {
			t.Fatalf("remove the passkey: %d", r.status)
		}
		time.Sleep(4 * time.Second)
		if r := other.get(app, nil); r.status != http.StatusFound || !strings.Contains(r.location(), "/login?") {
			t.Fatalf("a removed passkey's session still reaches the app: %d", r.status)
		}
		if r := signIn(newBrowser(t), rpID); r.status == http.StatusFound {
			t.Fatal("a removed passkey still signs in")
		}
	})

	t.Run("a person signs out on every other device from Your sessions and stays signed in here", func(t *testing.T) {
		here, other := newBrowser(t), newBrowser(t)
		here.signIn("https://app."+domain+"/", "dana@example.org")
		other.signIn("https://app."+domain+"/", "dana@example.org")
		if r := other.get("https://app."+domain+"/", nil); r.status != http.StatusOK {
			t.Fatalf("the other browser: %d", r.status)
		}
		ask := here.get(authHost+"/sessions?confirm=others", nil)
		if ask.status != http.StatusOK || !strings.Contains(ask.body, `action="/sessions/end-others"`) {
			t.Fatalf("Your sessions: %d", ask.status)
		}
		if r := here.submit("/sessions/end-others", hidden(ask.body)); r.status != http.StatusFound {
			t.Fatalf("sign out every other device: %d", r.status)
		}
		if r := other.get("https://app."+domain+"/", nil); !strings.Contains(r.location(), "/login?") {
			t.Errorf("the other browser after: %d to %q", r.status, r.location())
		}
		if r := here.get("https://app."+domain+"/", nil); r.status != http.StatusOK {
			t.Errorf("this browser after: %d to %q", r.status, r.location())
		}
	})

	t.Run("cara and dev sign in for the TLS-cookie step", func(t *testing.T) {
		// scripts/e2e.sh names a file in E2E_TLS_SESSIONS for the main pass
		// only. The TLS-cookie step that follows, on the same database,
		// sends no code, so it takes these two sessions, signed in here by
		// emailed code, and sends their tokens under the old cookie name.
		// This runs before the per-network limit is spent.
		path := os.Getenv("E2E_TLS_SESSIONS")
		if path == "" {
			t.Skip("scripts/e2e.sh sets E2E_TLS_SESSIONS for the main pass only")
		}
		var lines []string
		for _, who := range []string{"cara@example.org", "dev@example.net"} {
			b := newBrowser(t)
			b.signIn("https://app."+domain+"/", who)
			if h := appSees(t, b.get("https://app."+domain+"/", nil)); h.Get("Remote-User") != who {
				t.Fatalf("%s reached the app as %q", who, h.Get("Remote-User"))
			}
			tok := b.cookie("app."+domain, cookieKey)
			if tok == "" || strings.Contains(tok, ".") {
				t.Fatalf("%s holds %q", who, tok)
			}
			lines = append(lines, who+"="+tok)
		}
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("signing out ends the session for every app", func(t *testing.T) {
		confirm := alice.get(authHost+"/logout", nil)
		r := alice.submit("/logout", hidden(confirm.body))
		if r.status != http.StatusFound {
			t.Fatalf("sign out: %d", r.status)
		}
		for _, host := range []string{"app", "open", "reports"} {
			if r := alice.get("https://"+host+"."+domain+"/", nil); !strings.Contains(r.location(), "/login?") {
				t.Errorf("%s after sign-out: %d to %q", host, r.status, r.location())
			}
		}
	})

	t.Run("a forged forwarded address does not escape the per-network limit", func(t *testing.T) {
		b := newBrowser(t)
		login := b.startAt("https://app." + domain + "/")
		for i := 0; i < 45; i++ {
			form := hidden(login.body)
			form.Set("email", fmt.Sprintf("flood%d@example.org", i))
			r := b.do(http.MethodPost, authHost+"/request", form, map[string]string{
				"Origin": "null", "Sec-Fetch-Site": "same-origin",
				"X-Forwarded-For": fmt.Sprintf("198.51.100.%d", i+1), "X-Real-IP": fmt.Sprintf("203.0.113.%d", i+1),
			})
			if r.status == http.StatusTooManyRequests {
				t.Logf("refused after %d requests", i+1)
				return
			}
		}
		t.Fatal("45 requests with a new forwarded address each were never refused; the limit is keyed on a forgeable header")
	})
}

// setUpAtDoor signs addr in by email, takes it to the admin door, enters the
// setup code, reads the new secret's key from the door, enters a wrong first
// code and then a right one, and returns the secret once the admin pages
// open.
func setUpAtDoor(t *testing.T, b *browser, addr, setupCode string) string {
	t.Helper()
	if setupCode == "" {
		t.Fatal("no setup code")
	}
	before := codesTo(t, addr)
	codePage := b.requestCode(b.startAt("https://roles."+domain+"/"), addr, false)
	code, _ := codeFor(t, addr, before)
	form := hidden(codePage.body)
	form.Set("code", code)
	if r := b.submit("/verify-code", form); r.status != http.StatusFound {
		t.Fatalf("email code: %d", r.status)
	}
	r := b.get(authHost+"/admin/", nil)
	if !strings.HasPrefix(r.location(), authHost+"/totp?rd=") {
		t.Fatalf("admin pages without an authenticator: %d to %q, want the door", r.status, r.location())
	}
	door := r.location()
	page := b.get(door, nil)
	if page.status != http.StatusOK || !strings.Contains(page.body, `action="/totp/setup"`) {
		t.Fatalf("the door without an authenticator: %d: %.300s", page.status, page.body)
	}
	wrong := hidden(page.body)
	wrong.Set("code", "AAAA-AAAA-AAAA-AAAA")
	if r := b.submit("/totp/setup", wrong); r.status != http.StatusUnauthorized {
		t.Fatalf("a wrong setup code: %d", r.status)
	}
	page = b.get(door, nil)
	right := hidden(page.body)
	right.Set("code", setupCode)
	if r := b.submit("/totp/setup", right); r.status != http.StatusSeeOther || strings.Contains(r.location(), setupCode) {
		t.Fatalf("the setup code: %d to %q", r.status, r.location())
	}
	page = b.get(door, nil)
	m := regexp.MustCompile(`<p class="setup-key">([A-Z2-7 ]+)</p>`).FindStringSubmatch(page.body)
	if page.status != http.StatusOK || m == nil || !strings.Contains(page.body, "<svg") {
		t.Fatalf("the door after the setup code: %d: %.300s", page.status, page.body)
	}
	secret := strings.ReplaceAll(m[1], " ", "")
	if r := b.get(authHost+"/admin/", nil); r.status == http.StatusOK {
		t.Fatal("the admin pages opened before the authenticator was saved")
	}
	bad := hidden(page.body)
	bad.Set("code", "000000")
	if r := b.submit("/totp/setup/confirm", bad); r.status != http.StatusUnauthorized {
		t.Fatalf("a wrong first code: %d", r.status)
	}
	otpCode, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	page = b.get(door, nil)
	good := hidden(page.body)
	good.Set("code", otpCode)
	if r := b.submit("/totp/setup/confirm", good); r.status != http.StatusFound && r.status != http.StatusOK {
		t.Fatalf("the right first code: %d: %.300s", r.status, r.body)
	}
	if r := b.get(authHost+"/admin/", nil); r.status != http.StatusOK {
		t.Fatalf("admin pages after the authenticator was saved: %d", r.status)
	}
	return secret
}
