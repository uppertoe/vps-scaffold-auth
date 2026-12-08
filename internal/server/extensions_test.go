package server

import (
	"bytes"
	"context"
	"html"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/otp"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// loginAs signs a person in and leaves the client holding a session. In the
// standard build it runs the full email-OTP flow. The demonstration build
// takes no typed address (/request is closed), and its own sign-in
// (/demo/start, /demo/send and /verify-code) admits only a persona's address,
// which is never one a test grants a role to, so there loginAs finishes the
// sign-in at the point /verify-code does after a correct code: the same role
// lookup, session and cookies (completeLogin), without the code. The
// demonstration's own sign-in is tested in signin_demo_test.go.
func loginAs(t *testing.T, c *client, sender *captureSender, email string, form url.Values) {
	t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("email", email)
	if config.Build != "standard" {
		loginWithoutCode(t, c, sender, email, form)
		return
	}
	// Drop any code captured by a previous login so code() waits for this login's
	// fresh message rather than racing on a stale last (sends are detached).
	sender.reset()
	c.postForm("/request", form)
	code := sender.code()
	if code == "" {
		t.Fatalf("no code captured for %s", email)
	}
	rec := c.postForm("/verify-code", url.Values{"code": {code}})
	if rec.Code != http.StatusFound {
		t.Fatalf("verify-code status = %d", rec.Code)
	}
}

// testServers records the server each test sender belongs to, so loginAs can
// find it in the demonstration build.
var testServers sync.Map

// loginWithoutCode is loginAs for a build that has no /request: it makes the
// session /verify-code makes for a correct code, and the client keeps the
// cookies as a browser would.
func loginWithoutCode(t *testing.T, c *client, sender *captureSender, email string, form url.Values) {
	t.Helper()
	v, ok := testServers.Load(sender)
	if !ok {
		t.Fatalf("no test server is recorded for the sender of %s", email)
	}
	srv := v.(*Server)
	req := httptest.NewRequest(http.MethodPost, "/verify-code", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "10.0.0.1:1234"
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	now := srv.now()
	rd := authz.SafeRedirect(form.Get("rd"), srv.cfg.Domain, "")
	role := srv.loginRole(req.Context(), email, srv.openForSignIn(req, rd))
	if role == authz.RoleDeny {
		t.Fatalf("%s may not sign in", email)
	}
	rec := httptest.NewRecorder()
	srv.recordAuth(req, email, store.AuthEventVerify, store.AuthOutcomeOK)
	srv.completeLogin(rec, req, email, role, rd, form.Get("remember") != "", false, 0, now)
	if rec.Code != http.StatusFound {
		t.Fatalf("sign-in status = %d", rec.Code)
	}
	for _, ck := range rec.Result().Cookies() {
		if ck.MaxAge < 0 {
			delete(c.cookies, ck.Name)
		} else {
			c.cookies[ck.Name] = ck
		}
	}
}

func TestRememberMeExtendsCookie(t *testing.T) {
	srv, sender := testServer(t)
	srv.cfg.SessionRememberTTL = 720 * time.Hour
	c := newClient(t, srv.Handler())

	loginAs(t, c, sender, "user@example.com", url.Values{"remember": {"1"}})
	ck := c.cookies[session.SessionCookie]
	if ck == nil {
		t.Fatal("no session cookie set")
	}
	// Remember-me should be far longer than the 1h default TTL.
	if ck.MaxAge < int((24 * time.Hour).Seconds()) {
		t.Errorf("remember-me MaxAge = %d, want >= 1 day", ck.MaxAge)
	}
}

func TestDefaultSessionShortCookie(t *testing.T) {
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	ck := c.cookies[session.SessionCookie]
	if ck == nil || ck.MaxAge > int((2*time.Hour).Seconds()) {
		t.Errorf("default session MaxAge = %v, want ~1h", ck)
	}
}

func TestDBGroupsSurfacedInHeader(t *testing.T) {
	srv, sender := testServer(t)
	ctx := context.Background()
	if err := srv.store.CreateGroup(ctx, "whitelisted", ""); err != nil {
		t.Fatal(err)
	}
	if err := addGroupMember(ctx, srv.store, "whitelisted", "user@example.com"); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	got := groupsAfter(t, srv, c, anyGuard(t, srv))
	if got != "user,whitelisted" {
		t.Errorf("groups = %q, want user,whitelisted", got)
	}
}

// mintGroupCode inserts a card that names no app, as a card made for a group
// before app roles is stored now, and returns its raw token.
func mintGroupCode(t *testing.T, srv *Server, label string) string {
	t.Helper()
	token, err := breakglass.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := srv.secrets.Seal(token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.CreateBreakGlassCode(context.Background(), store.BreakGlassCode{
		Label: label, TokenEnc: enc, TokenHash: otp.Hash(token),
	}); err != nil {
		t.Fatal(err)
	}
	return token
}

// mintCode mints a card for the user role of the app groupGuard names for
// group, so groupGuard(t, srv, group) is the guard the card opens.
func mintCode(t *testing.T, srv *Server, label, group string) string {
	t.Helper()
	return mintCardFor(t, srv, label, group, appForGroup(group))
}

// mintCardFor is mintCode for a card that opens app.
func mintCardFor(t *testing.T, srv *Server, label, group, app string) string {
	t.Helper()
	groupGuard(t, srv, group)
	token, err := breakglass.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := srv.secrets.Seal(token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.CreateBreakGlassCode(context.Background(), store.BreakGlassCode{
		Label: label, App: app, Role: "user", TokenEnc: enc, TokenHash: otp.Hash(token),
	}); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	return token
}

func TestBreakGlassGrantsAndLogs(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _ := testServer(t)
	token := mintCode(t, srv, "Assembly Lab 1", "plant_room_break_glass")
	c := newClient(t, srv.Handler())

	rec := c.scan(token)
	if rec.Code != http.StatusFound {
		t.Fatalf("scan status = %d, want 302", rec.Code)
	}
	// Session granted, but only on a route that requires this code's group
	// (break-glass is deny-by-default elsewhere).
	rec = c.get("/verify", groupGuard(t, srv, "plant_room_break_glass"))
	if rec.Code != http.StatusOK {
		t.Fatalf("/verify after scan = %d, want 200", rec.Code)
	}
	if g := rec.Header().Get("Remote-Roles"); g != "user" {
		t.Errorf("Remote-Roles = %q, want user", g)
	}
	// Audited.
	events, err := withoutViews(srv.store.ListBreakGlassEvents(context.Background(), 0, 10, 0))
	if err != nil || len(events) != 1 || events[0].Outcome != store.OutcomeGranted {
		t.Fatalf("events = %+v, err=%v", events, err)
	}
}

func TestBreakGlassRevokedDenied(t *testing.T) {
	srv, _ := testServer(t)
	token := mintCode(t, srv, "Old Card", "g")
	code, _, _ := srv.store.LookupBreakGlassByTokenHash(context.Background(), otp.Hash(token))
	if err := srv.store.RevokeBreakGlassCode(context.Background(), code.ID); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	rec := c.scan(token)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("revoked scan status = %d, want 404", rec.Code)
	}
	if rec := c.get("/verify", nil); rec.Code == http.StatusOK {
		t.Error("revoked scan should not grant a session")
	}
}

func TestBreakGlassSessionNotRenewed(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _ := testServer(t)
	// Make any read past the renew threshold.
	srv.cfg.BreakGlassSessionTTL = time.Hour
	token := mintCode(t, srv, "Lab", "g")
	c := newClient(t, srv.Handler())
	c.scan(token)

	before := c.cookies[session.SessionCookie].Value
	// Advance time beyond the renew window; a normal session would re-issue.
	srv.now = func() time.Time { return time.Now().Add(45 * time.Minute) }
	c.get("/verify", groupGuard(t, srv, "g"))
	after := c.cookies[session.SessionCookie]
	if after != nil && after.Value != before {
		t.Error("break-glass session was renewed; it must expire at its short TTL")
	}
}

func TestAdminRequiresAdminGroup(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())

	// Anonymous → redirected to login.
	if rec := c.get("/admin/break", nil); rec.Code != http.StatusFound {
		t.Fatalf("anon /admin/break = %d, want 302", rec.Code)
	}

	// Regular user → still redirected (no admin group).
	loginAs(t, c, sender, "user@example.com", nil)
	if rec := c.get("/admin/break", nil); rec.Code != http.StatusFound {
		t.Fatalf("user /admin/break = %d, want 302", rec.Code)
	}

	// Admin → allowed.
	ac := newClient(t, srv.Handler())
	loginAs(t, ac, sender, "admin@example.com", nil)
	rec := ac.get("/admin/break", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin /admin/break = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Break-glass cards") {
		t.Error("admin page did not render expected content")
	}
}

func TestAdminCreateCodeCSRF(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardsAdmin(t)

	// Missing token → 403.
	if rec := c.postForm("/admin/break", url.Values{"label": {"L"}, "app": {"notebook"}, "page.notebook": {"/search"}}); rec.Code != http.StatusForbidden {
		t.Fatalf("no-CSRF create = %d, want 403", rec.Code)
	}

	// Valid token → created.
	newCard(t, srv, c, "Angio 1", "/search")
	codes, _ := srv.store.ListBreakGlassCodes(context.Background())
	if len(codes) != 1 || codes[0].Label != "Angio 1" {
		t.Fatalf("codes = %+v", codes)
	}
	// The stored token is ciphertext, never plaintext.
	if !strings.HasPrefix(codes[0].TokenEnc, "v1:") {
		t.Errorf("token not encrypted at rest: %q", codes[0].TokenEnc)
	}
}

func TestAppSettingsOverrideBreakGlassTTL(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _ := testServer(t)
	srv.cfg.BreakGlassSessionTTL = time.Hour // env default
	// Admin saves an 8h override.
	if err := srv.store.SaveAppSettings(context.Background(), 8*3600, "", ""); err != nil {
		t.Fatal(err)
	}
	token := mintCode(t, srv, "Lab", "g")
	c := newClient(t, srv.Handler())
	c.scan(token)
	ck := c.cookies[session.SessionCookie]
	if ck == nil {
		t.Fatal("no break-glass session issued")
	}
	// The cookie MaxAge should reflect the 8h override, not the 1h env default.
	if ck.MaxAge < int((7 * time.Hour).Seconds()) {
		t.Errorf("break-glass MaxAge = %d, want ~8h (override not applied)", ck.MaxAge)
	}
}

func TestBrandingLogoServed(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	ctx := context.Background()
	if err := srv.store.SetBrandingImage(ctx, store.BrandingLogo, []byte{0x89, 'P', 'N', 'G', 1, 2}, "image/png"); err != nil {
		t.Fatal(err)
	}

	// Public logo route serves it.
	c := newClient(t, srv.Handler())
	rec := c.get("/logo.img", nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("logo route: status=%d type=%q", rec.Code, rec.Header().Get("Content-Type"))
	}

	// Login page references the logo at its versioned address.
	logoSrc := `src="/logo.img?v=` + logoVersion([]byte{0x89, 'P', 'N', 'G', 1, 2}) + `"`
	body := c.get("/login", nil).Body.String()
	if !strings.Contains(body, logoSrc) {
		t.Errorf("login page does not show the branding logo at %s", logoSrc)
	}
	// The logo is also the page's icon, and the favicon for pages that link
	// none.
	iconLink := `<link rel="icon" href="/logo.img?v=` + logoVersion([]byte{0x89, 'P', 'N', 'G', 1, 2}) + `" type="image/png">`
	if !strings.Contains(body, iconLink) {
		t.Errorf("login page has no icon link %s", iconLink)
	}
	if rec := c.get("/favicon.ico", nil); rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" || rec.Body.Len() != 6 {
		t.Errorf("favicon: status=%d type=%q len=%d, want the logo", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
	}

	// The old branding page now sends an administrator to Settings, where
	// the site logo is set.
	ac := newClient(t, srv.Handler())
	loginAs(t, ac, sender, "admin@example.com", nil)
	if rec := ac.get("/admin/branding", nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/settings#logo" {
		t.Errorf("GET /admin/branding = %d %q, want a redirect to Settings", rec.Code, rec.Header().Get("Location"))
	}
	if body := ac.get("/admin/settings", nil).Body.String(); !strings.Contains(body, "/admin/branding/logo/img") {
		t.Error("the Settings page does not show the site logo")
	}
}

func TestAdminSettingsPageAndSave(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	tok := extractCSRF(t, c.get("/admin/settings", nil).Body.String())

	// Invalid hours rejected.
	if rec := c.postForm("/admin/settings", url.Values{"csrf": {tok}, "hours": {"999"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range hours = %d, want 400", rec.Code)
	}
	// A plain http webhook is refused, with the approved wording, and saves
	// nothing.
	for _, hook := range []string{"http://ntfy.sh/x", "HTTP://ntfy.sh/x", "ftp://ntfy.sh/x", "//ntfy.sh/x"} {
		rec := c.postForm("/admin/settings", url.Values{"csrf": {tok}, "hours": {"8"}, "webhook": {hook}})
		if rec.Code != http.StatusBadRequest || !strings.Contains(html.UnescapeString(rec.Body.String()), msgWebhookNotHTTPS) {
			t.Fatalf("webhook %q = %d, want 400 with the https message", hook, rec.Code)
		}
	}
	if as, _ := srv.store.GetAppSettings(context.Background()); as.WebhookURL != "" {
		t.Fatalf("a refused webhook was saved: %q", as.WebhookURL)
	}
	// Valid save.
	rec := c.postForm("/admin/settings", url.Values{
		"csrf": {tok}, "hours": {"8"}, "emails": {"oncall@example.com"}, "webhook": {"https://ntfy.sh/x"},
	})
	if rec.Code != http.StatusFound {
		t.Fatalf("save settings = %d, want 302", rec.Code)
	}
	as, err := srv.store.GetAppSettings(context.Background())
	if err != nil || !as.Exists || as.BreakGlassSecs != 8*3600 || as.WebhookURL != "https://ntfy.sh/x" {
		t.Fatalf("settings not saved: %+v err=%v", as, err)
	}
}

func extractCSRF(t *testing.T, body string) string {
	t.Helper()
	const marker = `name="csrf" value="`
	i := strings.Index(body, marker)
	if i < 0 {
		t.Fatal("no csrf field in page")
	}
	rest := body[i+len(marker):]
	j := strings.IndexByte(rest, '"')
	return rest[:j]
}

// The logo's versioned URL is cached for a year; any other request revalidates
// by ETag, so a stale or invented version never pins an old logo.
func TestLogoCacheHeaders(t *testing.T) {
	srv, _ := testServer(t)
	ctx := context.Background()
	logo := []byte{0x89, 'P', 'N', 'G', 7, 8, 9}
	if err := srv.store.SetBrandingImage(ctx, store.BrandingLogo, logo, "image/png"); err != nil {
		t.Fatal(err)
	}
	v := logoVersion(logo)
	c := newClient(t, srv.Handler())

	rec := c.get("/logo.img?v="+v, nil)
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Errorf("versioned logo Cache-Control = %q", got)
	}
	if got := rec.Header().Get("ETag"); got != `"`+v+`"` {
		t.Errorf("ETag = %q", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != "default-src 'none'; sandbox; frame-ancestors 'none'" {
		t.Errorf("logo CSP = %q, want the sandboxed image policy", got)
	}

	for _, target := range []string{"/logo.img", "/logo.img?v=0000000000000000"} {
		if got := c.get(target, nil).Header().Get("Cache-Control"); got != "no-cache" {
			t.Errorf("%s Cache-Control = %q, want no-cache", target, got)
		}
	}

	rec = c.get("/logo.img", map[string]string{"If-None-Match": `"` + v + `"`})
	if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
		t.Errorf("If-None-Match: status=%d body=%d bytes, want 304 and no body", rec.Code, rec.Body.Len())
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != "default-src 'none'; sandbox; frame-ancestors 'none'" {
		t.Errorf("304 CSP = %q, want the sandboxed image policy", got)
	}

	// Pages keep no-store.
	if got := c.get("/login", nil).Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("login page Cache-Control = %q, want no-store", got)
	}
}

// A logo saved in the admin UI reaches the sign-in page at once, despite the
// logo cache.
func TestLogoCacheClearedOnBrandingSave(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	upload := func(logo []byte) {
		tok := extractCSRF(t, c.get("/admin/settings", nil).Body.String())
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		mw.WriteField("csrf", tok)
		fw, _ := mw.CreateFormFile("logo", "logo.png")
		fw.Write(logo)
		mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/admin/branding", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		if rec := c.do(req); rec.Code >= 400 {
			t.Fatalf("branding upload: status %d", rec.Code)
		}
	}
	anon := newClient(t, srv.Handler())
	for _, logo := range [][]byte{testPNG(t, 8, 8, false, 1), testPNG(t, 8, 8, false, 2)} {
		upload(logo)
		want := `src="/logo.img?v=` + logoVersion(logo) + `"`
		if body := anon.get("/login", nil).Body.String(); !strings.Contains(body, want) {
			t.Errorf("login page does not show %s after the save", want)
		}
	}
}

// Rendering a public page does not copy the logo: anonymous GET /login has no
// rate limit, so a per-page copy of a 2 MB logo would be a cheap way to
// exhaust memory.
func TestLoginPageDoesNotCopyLogo(t *testing.T) {
	srv, _ := testServer(t)
	logo := testPNG(t, 700, 700, true, 5) // about 2 MB
	if err := srv.store.SetBrandingImage(context.Background(), store.BrandingLogo, logo, "image/png"); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	c.get("/login", nil) // load the cache
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 20; i++ {
		c.get("/login", nil)
	}
	runtime.ReadMemStats(&after)
	if perPage := (after.TotalAlloc - before.TotalAlloc) / 20; perPage > uint64(len(logo))/4 {
		t.Errorf("each /login allocated %d bytes with a %d-byte logo", perPage, len(logo))
	}
}

// With no logo set, the favicon is missing rather than empty, and the pages
// link no icon.
func TestNoFaviconWithoutALogo(t *testing.T) {
	srv, _ := testServer(t)
	c := newClient(t, srv.Handler())
	if rec := c.get("/favicon.ico", nil); rec.Code != http.StatusNotFound {
		t.Errorf("favicon with no logo: status=%d, want 404", rec.Code)
	}
	if body := c.get("/login", nil).Body.String(); strings.Contains(body, `rel="icon"`) {
		t.Error("login page links an icon with no logo set")
	}
}
