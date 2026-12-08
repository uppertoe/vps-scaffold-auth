package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The smoke session (smoke.go, G93): the deploy check's session, which every
// guard refuses and no page or listing shows. These tests are the design's
// threats, written before the feature.

// smokeAnswer is what POST /smoke-session answers.
type smokeAnswer struct {
	Cookie    string `json:"cookie"`
	Value     string `json:"value"`
	Expires   string `json:"expires"`
	PublicURL string `json:"public_url"`
}

// smokeRequest is a POST to /smoke-session from peer, as the command inside
// the container sends it.
func smokeRequest(peer string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/smoke-session", nil)
	r.RemoteAddr = peer
	return r
}

// mintSmoke mints a smoke session from loopback and returns the answer.
func mintSmoke(t testing.TB, srv *Server) smokeAnswer {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, smokeRequest("127.0.0.1:40000"))
	if rec.Code != http.StatusOK {
		t.Fatalf("mint from loopback = %d %q, want 200", rec.Code, rec.Body.String())
	}
	var a smokeAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
		t.Fatalf("mint answer %q: %v", rec.Body.String(), err)
	}
	return a
}

// smokeClient is a client holding only the smoke session's cookie, as the
// hook sends it.
func smokeClient(t testing.TB, srv *Server, a smokeAnswer) *client {
	c := newClient(t, srv.Handler())
	c.cookies[a.Cookie] = &http.Cookie{Name: a.Cookie, Value: a.Value}
	return c
}

// smokeRows are the live sessions of the smoke kind, from the database.
func smokeRows(t testing.TB, srv *Server) []store.Session {
	t.Helper()
	rows, err := srv.store.ListSessions(context.Background(), srv.now())
	if err != nil {
		t.Fatal(err)
	}
	var out []store.Session
	for _, x := range rows {
		if x.Kind == session.KindSmoke {
			out = append(out, x)
		}
	}
	return out
}

// The mint answers only a request whose TCP peer is loopback. Every other
// peer, and every method but POST, is answered 404, as an absent route is,
// and starts nothing.
func TestSmokeMintOnlyFromLoopback(t *testing.T) {
	srv, _ := testServer(t)
	for _, peer := range []string{"10.0.0.1:1234", "172.18.0.3:5000", "203.0.113.9:443", "[::ffff:10.0.0.1]:80", "[2001:db8::1]:80", "localhost:80", "garbage"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, smokeRequest(peer))
		if rec.Code != http.StatusNotFound {
			t.Errorf("mint from %s = %d, want 404", peer, rec.Code)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPut} {
		r := httptest.NewRequest(method, "/smoke-session", nil)
		r.RemoteAddr = "127.0.0.1:40000"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s from loopback = %d, want 404", method, rec.Code)
		}
	}
	if n := len(smokeRows(t, srv)); n != 0 {
		t.Fatalf("%d smoke sessions after refused mints, want none", n)
	}
	for _, peer := range []string{"127.0.0.1:40000", "127.0.0.2:40000", "[::1]:40000"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, smokeRequest(peer))
		if rec.Code != http.StatusOK {
			t.Errorf("mint from %s = %d, want 200", peer, rec.Code)
		}
	}
}

// A request that came through any proxy is refused, even from loopback, so a
// proxy on the same host (or in the same network namespace) cannot pass a
// client's request on to the mint.
func TestSmokeMintRefusesForwardedRequests(t *testing.T) {
	srv, _ := testServer(t)
	for name, value := range map[string]string{
		"X-Forwarded-For":   "127.0.0.1",
		"X-Forwarded-Host":  "auth.example.com",
		"X-Forwarded-Proto": "https",
		"Forwarded":         "for=127.0.0.1",
		"X-Forwarded-Uri":   "/smoke-session",
		"X-Real-IP":         "127.0.0.1",
	} {
		r := smokeRequest("127.0.0.1:40000")
		r.Header.Set(name, value)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, r)
		if rec.Code != http.StatusNotFound {
			t.Errorf("mint with %s = %d, want 404", name, rec.Code)
		}
	}
	if n := len(smokeRows(t, srv)); n != 0 {
		t.Fatalf("%d smoke sessions after refused mints, want none", n)
	}
}

// Over a real connection, the peer the gateway sees is the one that
// dialled: a loopback client is answered.
func TestSmokeMintOverAConnection(t *testing.T) {
	srv, _ := testServer(t)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	res, err := http.Post(ts.URL+"/smoke-session", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"value"`) {
		t.Fatalf("mint over loopback = %d %q", res.StatusCode, body)
	}
}

// The answer names the cookie, its value, its expiry two minutes on and the
// public URL; the row is a smoke session with the label, no groups and no
// address; the process log has one line, without the token.
func TestSmokeMintAnswer(t *testing.T) {
	srv, _ := testServer(t)
	now := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return now }
	logs := proclogtest.Capture(t)
	a := mintSmoke(t, srv)
	if a.Cookie != srv.sessions.SessionName() || a.Value == "" || a.PublicURL != "https://auth.example.com" {
		t.Errorf("answer = %+v", a)
	}
	if a.Expires != "2026-12-07T09:02:00Z" {
		t.Errorf("expires = %q, want two minutes on", a.Expires)
	}
	rows := smokeRows(t, srv)
	if len(rows) != 1 {
		t.Fatalf("%d smoke rows, want 1", len(rows))
	}
	x := rows[0]
	if x.Email != smokeLabel || x.Groups != "" || x.Passkey != 0 || x.Card != 0 || x.TOTP || x.Step != 0 || !x.Expires.Equal(now.Add(2*time.Minute)) {
		t.Errorf("row = %+v", x)
	}
	if strings.Contains(x.Email, "@") {
		t.Errorf("the smoke label %q is an address", x.Email)
	}
	text := logs.Text(t)
	if strings.Contains(text, a.Value) {
		t.Error("the process log holds the token")
	}
	if n := strings.Count(text, "smoke session started"); n != 1 {
		t.Errorf("%d log lines for the mint, want 1: %q", n, text)
	}
	if ev, err := listAuthEvents(context.Background(), srv.store, "", 10); err != nil || len(ev) != 0 {
		t.Errorf("sign-in log = %v, %v; want nothing", ev, err)
	}
	if ev, err := srv.store.ListAdminEvents(context.Background(), 10, 0); err != nil || len(ev) != 0 {
		t.Errorf("admin log = %v, %v; want nothing", ev, err)
	}
}

// At most one smoke session is live: a second mint replaces the first, so a
// hook that died mid-check never blocks the next deploy.
func TestSmokeMintReplacesThePrevious(t *testing.T) {
	srv, _ := testServer(t)
	guard := anyGuard(t, srv)
	first := mintSmoke(t, srv)
	second := mintSmoke(t, srv)
	if first.Value == second.Value {
		t.Fatal("two mints gave one token")
	}
	if n := len(smokeRows(t, srv)); n != 1 {
		t.Fatalf("%d smoke sessions live, want 1", n)
	}
	if rec := smokeClient(t, srv, first).get("/verify", guard); rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login?") {
		t.Errorf("the replaced smoke session = %d to %q, want sent to sign in", rec.Code, rec.Header().Get("Location"))
	}
	wantDenied(t, "the new smoke session", smokeClient(t, srv, second).get("/verify", guard))
}

// Every guard refuses a smoke session with the plain denial, whatever grants
// name it, whatever network the client is inside, and whatever the guard
// asks: a declared role, an undeclared app or role, a person guard, a guard
// that names no app. The refusal carries no identity and no assertion,
// writes no refusal line, and records no access or role use.
func TestSmokeSessionRefusedAtEveryGuard(t *testing.T) {
	srv, _ := rolesServer(t, "rdh=10.0.0.0/8") // the test client is 10.0.0.1
	ctx := context.Background()
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignGuests})
	// The label is not an address, so no grant can name it; were one to,
	// TestDecideExhaustively holds that it would admit nothing.
	if err := addRoleAssignment(ctx, srv.store, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: smokeLabel, How: store.AssignedByAdmin}); err == nil {
		t.Error("a role was given to the smoke label")
	}
	srv.forgetRoles()
	c := smokeClient(t, srv, mintSmoke(t, srv))
	logs := proclogtest.Capture(t)

	person := roleGuard("nd", "")
	person["X-Auth-Require"] = "person"
	noApp := map[string]string{"X-Forwarded-Host": "nd.example.com", "X-Auth-Role": "user"}
	for what, h := range map[string]map[string]string{
		"a role a network holds":   roleGuard("nd", ""),
		"a role guests hold":       roleGuard("enquiries", ""),
		"a role given to its name": roleGuard("enquiries", "admin"),
		"an undeclared app":        roleGuard("nowhere", ""),
		"an undeclared role":       roleGuard("nd", "editor"),
		"a person guard":           person,
		"a guard naming no app":    noApp,
	} {
		rec := c.get("/verify", h)
		wantDenied(t, what, rec)
		if strings.Contains(rec.Header().Get("Location"), "rp=1") {
			t.Errorf("%s: refused as a card at a person guard", what)
		}
		for k, v := range rec.Header() {
			if strings.HasPrefix(k, "Remote-") && strings.Join(v, "") != "" {
				t.Errorf("%s: the refusal carries %s: %q", what, k, v)
			}
		}
		if rec.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s: the refusal sets a cookie: %q", what, rec.Header().Get("Set-Cookie"))
		}
	}
	if strings.Contains(logs.Text(t), "refused (") {
		t.Errorf("refusal lines for a smoke session: %q", logs.Text(t))
	}
	if got, err := listAppAccess(ctx, srv.store, "", 10); err != nil || len(got) != 0 {
		t.Errorf("app access = %v, %v; want nothing", got, err)
	}
	if got, err := srv.store.ListRoleUse(ctx); err != nil || len(got) != 0 {
		t.Errorf("role use = %v, %v; want nothing", got, err)
	}
}

// A smoke session is never renewed: neither when its renewal would be due
// nor when membership changes, either of which would send it through the
// renewal that ends a session nobody may hold.
func TestSmokeSessionNotRenewed(t *testing.T) {
	srv, _ := testServerWith(t, func(c *config.Config) { c.SessionRenew = time.Second })
	guard := anyGuard(t, srv)
	start := time.Now()
	srv.now = func() time.Time { return start }
	a := mintSmoke(t, srv)
	c := smokeClient(t, srv, a)
	before := smokeRows(t, srv)[0]

	srv.now = func() time.Time { return start.Add(30 * time.Second) }
	srv.markGroupsChanged(srv.now())
	srv.now = func() time.Time { return start.Add(time.Minute) }
	rec := c.get("/verify", guard)
	wantDenied(t, "after a renewal fell due and membership changed", rec)
	if rec.Header().Get("Set-Cookie") != "" {
		t.Errorf("the smoke session was given a cookie: %q", rec.Header().Get("Set-Cookie"))
	}
	after := smokeRows(t, srv)
	if len(after) != 1 || !after[0].Renewed.Equal(before.Renewed) || !after[0].Expires.Equal(before.Expires) {
		t.Errorf("the smoke row changed: %+v, then %+v", before, after)
	}
}

// After its two minutes, the smoke session is sent to sign in.
func TestSmokeSessionExpires(t *testing.T) {
	srv, _ := testServer(t)
	guard := anyGuard(t, srv)
	start := time.Now()
	srv.now = func() time.Time { return start }
	c := smokeClient(t, srv, mintSmoke(t, srv))
	srv.now = func() time.Time { return start.Add(119 * time.Second) }
	wantDenied(t, "within two minutes", c.get("/verify", guard))
	srv.now = func() time.Time { return start.Add(2 * time.Minute) }
	if rec := c.get("/verify", guard); rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login?") {
		t.Errorf("after two minutes = %d to %q, want sent to sign in", rec.Code, rec.Header().Get("Location"))
	}
}

// Outside /verify, a smoke session is no session: every page answers its
// cookie exactly as it answers a browser with none, and a form token is
// bound to no session.
func TestSmokeSessionInvisibleToPages(t *testing.T) {
	srv, _ := testServer(t)
	a := mintSmoke(t, srv)
	smoke := smokeClient(t, srv, a)
	nobody := newClient(t, srv.Handler())
	for _, path := range []string{"/", "/welcome", signedInPath, "/sessions", "/passkeys", "/account/delete", "/denied", "/denied?rp=1", "/admin/", "/admin/sessions", "/logout", "/totp"} {
		got, want := smoke.get(path, nil), nobody.get(path, nil)
		if got.Code != want.Code || got.Header().Get("Location") != want.Header().Get("Location") {
			t.Errorf("%s with the smoke cookie = %d to %q, without a cookie = %d to %q", path, got.Code, got.Header().Get("Location"), want.Code, want.Header().Get("Location"))
		}
		if strings.Contains(got.Body.String(), smokeLabel) {
			t.Errorf("%s shows the smoke label", path)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/sessions", nil)
	r.AddCookie(&http.Cookie{Name: a.Cookie, Value: a.Value})
	if id, ok := srv.readSession(r, srv.now()); ok {
		t.Errorf("readSession = %+v, want none", id)
	}
	if got := srv.sessions.Subject(r, srv.now()); got != "" {
		t.Errorf("form-token subject = %q, want none", got)
	}
}

// No listing of sessions shows a smoke session: not the administrators'
// Sessions page, not search, not the list behind every page.
func TestSmokeSessionLeftOutOfListings(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	mintSmoke(t, srv)
	for _, x := range srv.liveSessionsNow("", srv.now()) {
		if x.Kind == session.KindSmoke {
			t.Fatalf("liveSessionsNow lists the smoke session: %+v", x)
		}
	}
	if n := len(srv.liveSessionsNow(smokeLabel, srv.now())); n != 0 {
		t.Errorf("liveSessionsNow(%q) = %d sessions, want none", smokeLabel, n)
	}
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	for _, page := range []string{"/admin/sessions", searchPath + "?q=smoke", searchJSONPath + "?q=smoke", "/admin/people"} {
		rec := admin.get(page, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d", page, rec.Code)
		}
		if strings.Contains(rec.Body.String(), smokeLabel) || strings.Contains(rec.Body.String(), "smoke:") {
			t.Errorf("%s shows the smoke session", page)
		}
	}
}

// Sign out everyone ends a live smoke session, and the number reported
// leaves it out.
func TestSignOutEveryoneEndsTheSmokeSession(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	guard := anyGuard(t, srv)
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	smoke := smokeClient(t, srv, mintSmoke(t, srv))
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	csrf := adminCSRF(t, admin, sessionsPath+"?confirm=everyone")
	if rec := admin.postForm("/admin/sessions/end-all", url.Values{"csrf": {csrf}}); rec.Code != http.StatusFound {
		t.Fatalf("sign out everyone = %d", rec.Code)
	}
	if rec := smoke.get("/verify", guard); rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login?") {
		t.Errorf("the smoke session after sign out everyone = %d to %q, want sent to sign in", rec.Code, rec.Header().Get("Location"))
	}
	if n := len(smokeRows(t, srv)); n != 0 {
		t.Errorf("%d smoke rows after sign out everyone", n)
	}
	ev, err := srv.store.ListAdminEvents(context.Background(), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ev {
		if e.Action == store.AdminActionSessionsEndAll && e.Detail != "1" {
			t.Errorf("sign out everyone reported %s sessions, want 1 (amy's)", e.Detail)
		}
	}
}

// A restore found at start ends a smoke session made before it, and the
// number reported leaves it out.
func TestRestoreEndsTheSmokeSession(t *testing.T) {
	ctx := context.Background()
	w := newRestoreWorld(t)
	amy := newClient(t, w.srv.Handler())
	loginAs(t, amy, w.sender, "amy@example.com", nil)
	a := mintSmoke(t, w.srv)
	if err := w.st.MarkRestored(ctx); err != nil {
		t.Fatal(err)
	}
	w.st.Close()
	w.start()
	if n := w.restoreEvents(); n != 1 {
		t.Fatalf("%d restores recorded, want 1", n)
	}
	c := newClient(t, w.srv.Handler())
	c.cookies[a.Cookie] = &http.Cookie{Name: a.Cookie, Value: a.Value}
	if rec := c.get("/verify", guardFor(staffHarnessApp)); rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login?") {
		t.Errorf("the smoke session after a restore = %d to %q, want sent to sign in", rec.Code, rec.Header().Get("Location"))
	}
	ev, err := w.st.ListAdminEvents(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ev {
		if e.Action == store.AdminActionRestoreDetected && e.Detail != "1" {
			t.Errorf("the restore reported %s sessions, want 1 (amy's)", e.Detail)
		}
	}
}
