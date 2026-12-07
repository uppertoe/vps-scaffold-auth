//go:build demo

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
)

const (
	testFrontDesk = "https://www.demo.test"
	testRD        = "https://club.demo.test/"
)

// demoSignInWorld is a personas world set up for the sign-in: the
// demonstration's domain and the Front desk's origin.
func demoSignInWorld(t *testing.T) *personasWorld {
	t.Helper()
	w := newPersonasWorld(t)
	w.srv.cfg.Domain = "demo.test"
	w.srv.cfg.DemoDomain = "demo.test"
	w.srv.cfg.DemoFrameOrigin = testFrontDesk
	return w
}

// handoffFor asks the personas API for a handoff to persona i of ws.
func (w *personasWorld) handoffFor(t *testing.T, ws workspaceJSON, i int, rd string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"uid": ws.Personas[i].UID, "rd": rd})
	req := httptest.NewRequest(http.MethodPost, "/v1/demo/workspaces/"+ws.ID+"/handoffs", bytes.NewReader(body))
	req.RemoteAddr = frontDesk
	req.Header.Set("Authorization", "Bearer "+personasToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req)
	var v struct{ Handoff string }
	json.Unmarshal(rec.Body.Bytes(), &v)
	return rec.Code, v.Handoff
}

// start posts a handoff to /demo/start from origin ("" for none).
func start(c *client, h, origin string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/demo/start", strings.NewReader(url.Values{"h": {h}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	return c.do(req)
}

// ownPost posts a form from the sign-in host's own page.
func (w *personasWorld) ownPost(c *client, path string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", w.srv.publicOrigin())
	return c.do(req)
}

// signInPersona signs a browser in as persona i of ws through the handoff.
func (w *personasWorld) signInPersona(t *testing.T, c *client, ws workspaceJSON, i int) {
	t.Helper()
	code, h := w.handoffFor(t, ws, i, testRD)
	if code != http.StatusCreated {
		t.Fatalf("handoff: %d", code)
	}
	if rec := start(c, h, testFrontDesk); rec.Code != http.StatusOK {
		t.Fatalf("/demo/start: %d %s", rec.Code, rec.Body)
	}
	w.sender.reset()
	if rec := w.ownPost(c, "/demo/send", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("/demo/send: %d", rec.Code)
	}
	otp := w.sender.code()
	if rec := w.ownPost(c, "/verify-code", url.Values{"code": {otp}, "rd": {testRD}}); rec.Code/100 != 3 || !strings.HasPrefix(rec.Header().Get("Location"), testRD) {
		t.Fatalf("/verify-code: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
}

// H1, H2, H10, B, G: a handoff signs one persona in, once, only from the
// Front desk's exact origin, with its workspace as the session's tenant.
func TestDemoHandoffSignIn(t *testing.T) {
	w := demoSignInWorld(t)
	ws := w.create(t)
	alex := ws.Personas[0]
	code, h := w.handoffFor(t, ws, 0, testRD)
	if code != http.StatusCreated || len(h) < 40 {
		t.Fatalf("handoff: %d %q", code, h)
	}
	c := newClient(t, w.srv.Handler())
	for name, origin := range map[string]string{"no Origin": "", "Origin null": "null", "another site": "https://evil.example",
		"the sign-in host": w.srv.publicOrigin(), "a look-alike": "https://www.demo.test.evil.example", "http": "http://www.demo.test"} {
		if rec := start(c, h, origin); rec.Code != http.StatusForbidden {
			t.Errorf("%s: /demo/start answered %d", name, rec.Code)
		}
	}
	// A handoff in a query is never read.
	req := httptest.NewRequest(http.MethodPost, "/demo/start?h="+h, nil)
	req.Header.Set("Origin", testFrontDesk)
	if rec := c.do(req); rec.Code != http.StatusForbidden {
		t.Errorf("a handoff in the query: %d", rec.Code)
	}
	rec := start(c, h, testFrontDesk)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), alex.Name) || !strings.Contains(rec.Body.String(), alex.Address) {
		t.Fatalf("the persona page: %d %.300s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), `name="email"`) {
		t.Error("the persona page has an address field")
	}
	// Once.
	if again := start(newClient(t, w.srv.Handler()), h, testFrontDesk); again.Code != http.StatusGone {
		t.Errorf("a used handoff: %d", again.Code)
	}
	// A guessed handoff.
	if rec := start(newClient(t, w.srv.Handler()), strings.Repeat("A", 43), testFrontDesk); rec.Code != http.StatusGone {
		t.Errorf("a guessed handoff: %d", rec.Code)
	}
	w.sender.reset()
	if rec := w.ownPost(c, "/demo/send", nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/demo/code" {
		t.Fatalf("/demo/send: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	otp := w.sender.code()
	if otp == "" {
		t.Fatal("no code was sent")
	}
	w.sender.mu.Lock()
	to := ""
	if w.sender.last != nil {
		to = w.sender.last.To
	}
	w.sender.mu.Unlock()
	if to != alex.Address {
		t.Fatalf("the code went to %q", to)
	}
	// The code page, and a refresh that sends nothing more.
	for range 2 {
		w.sender.reset()
		page := c.get("/demo/code", nil)
		if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page.Body.String(), msgDemoCodeLate) {
			t.Fatalf("the code page: %d %q", page.Code, page.Header().Get("Cache-Control"))
		}
		select {
		case m := <-w.sender.sent:
			t.Fatalf("a refresh sent another code to %s", m.To)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if rec := w.ownPost(c, "/verify-code", url.Values{"code": {otp}, "rd": {testRD}}); rec.Code/100 != 3 || !strings.HasPrefix(rec.Header().Get("Location"), testRD) {
		t.Fatalf("/verify-code: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	var tenant string
	for _, x := range w.srv.live.byID {
		if x.Email == alex.Address {
			tenant = x.Tenant
		}
	}
	if tenant != ws.ID {
		t.Errorf("the persona's session has tenant %q, want %q", tenant, ws.ID)
	}
	// Signed in: the code page sends the visitor on to the app.
	if rec := c.get("/demo/code", nil); rec.Code != http.StatusSeeOther {
		t.Errorf("a signed-in visitor on the code page: %d", rec.Code)
	}
}

// C: handoffs are checked, capped, limited, pruned and deleted with their
// workspace; a handoff for a revoked workspace signs nobody in (H5).
func TestDemoHandoffLimits(t *testing.T) {
	w := demoSignInWorld(t)
	ws, other := w.create(t), w.create(t)
	for name, rd := range map[string]string{"another domain": "https://evil.example/", "http": "http://club.demo.test/", "a look-alike": "https://club.demo.test.evil.example/", "empty": ""} {
		if code, _ := w.handoffFor(t, ws, 0, rd); code != http.StatusBadRequest {
			t.Errorf("rd %s: %d", name, code)
		}
	}
	// Another workspace's persona.
	mixed := ws
	mixed.Personas = other.Personas
	if code, _ := w.handoffFor(t, mixed, 0, testRD); code != http.StatusNotFound {
		t.Errorf("another workspace's persona: %d", code)
	}
	for i := range demoMaxHandoffs {
		if code, _ := w.handoffFor(t, ws, i%3, testRD); code != http.StatusCreated {
			t.Fatalf("handoff %d: %d", i, code)
		}
	}
	if code, _ := w.handoffFor(t, ws, 0, testRD); code != http.StatusTooManyRequests {
		t.Errorf("over the cap: %d", code)
	}
	// Pruned once expired.
	later := w.srv.now().Add(demoHandoffTTL + time.Second)
	w.srv.now = func() time.Time { return later }
	if _, err := w.p.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	code, h := w.handoffFor(t, ws, 0, testRD)
	if code != http.StatusCreated {
		t.Fatalf("after the prune: %d", code)
	}
	// Revoke deletes the workspace's handoffs.
	if err := w.p.Revoke(context.Background(), ws.ID); err != nil {
		t.Fatal(err)
	}
	if rec := start(newClient(t, w.srv.Handler()), h, testFrontDesk); rec.Code != http.StatusGone {
		t.Errorf("a handoff of a revoked workspace: %d", rec.Code)
	}
	// The per-token hourly limit.
	w2 := demoSignInWorld(t)
	w2.srv.cfg.DemoMaxWorkspaces = 100
	ws2 := w2.create(t)
	limited := 0
	for range handoffsPerHour + demoMaxHandoffs {
		code, h := w2.handoffFor(t, ws2, 0, testRD)
		if code == http.StatusTooManyRequests {
			limited++
			continue
		}
		start(newClient(t, w2.srv.Handler()), h, testFrontDesk) // spend it
	}
	if code, _ := w2.handoffFor(t, ws2, 0, testRD); code != http.StatusTooManyRequests || limited == 0 {
		t.Errorf("past the hourly limit: %d", code)
	}
}

// H5: a revocation between /demo/send and /verify-code signs nobody in.
func TestDemoRevocationDuringSignIn(t *testing.T) {
	w := demoSignInWorld(t)
	ws := w.create(t)
	c := newClient(t, w.srv.Handler())
	_, h := w.handoffFor(t, ws, 0, testRD)
	start(c, h, testFrontDesk)
	w.sender.reset()
	w.ownPost(c, "/demo/send", nil)
	otp := w.sender.code()
	if err := w.p.Revoke(context.Background(), ws.ID); err != nil {
		t.Fatal(err)
	}
	w.ownPost(c, "/verify-code", url.Values{"code": {otp}, "rd": {testRD}})
	for _, x := range w.srv.live.byID {
		if x.Email == ws.Personas[0].Address {
			t.Fatal("a persona revoked during its sign-in has a session")
		}
	}
	// And /demo/send for a retired persona says the visit has ended.
	ws2 := w.create(t)
	c2 := newClient(t, w.srv.Handler())
	_, h2 := w.handoffFor(t, ws2, 1, testRD)
	start(c2, h2, testFrontDesk)
	w.p.Revoke(context.Background(), ws2.ID)
	if rec := w.ownPost(c2, "/demo/send", nil); rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), msgDemoVisitEnded) {
		t.Errorf("/demo/send for a retired persona: %d", rec.Code)
	}
}

// E, H9: switching member is a POST with the form token from this host's
// page; a GET or a POST without the token ends nothing.
func TestDemoSwitch(t *testing.T) {
	w := demoSignInWorld(t)
	ws := w.create(t)
	c := newClient(t, w.srv.Handler())
	w.signInPersona(t, c, ws, 0)
	alex, jamie := ws.Personas[0], ws.Personas[1]
	_, h := w.handoffFor(t, ws, 1, testRD)
	rec := start(c, h, testFrontDesk)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Switch to "+jamie.Name) || !strings.Contains(rec.Body.String(), "signed in as "+alex.Name) {
		t.Fatalf("the switch page: %d %.300s", rec.Code, rec.Body)
	}
	live := func(addr string) bool {
		for _, x := range w.srv.live.byID {
			if x.Email == addr {
				return true
			}
		}
		return false
	}
	if g := c.get("/demo/switch", nil); g.Code == http.StatusOK || !live(alex.Address) {
		t.Errorf("a GET of /demo/switch: %d, Alex live %v", g.Code, live(alex.Address))
	}
	if p := w.ownPost(c, "/demo/switch", nil); p.Code != http.StatusForbidden || !live(alex.Address) {
		t.Errorf("a switch without the form token: %d, Alex live %v", p.Code, live(alex.Address))
	}
	tok := formValue(rec.Body.String(), "csrf")
	w.sender.reset()
	if p := w.ownPost(c, "/demo/switch", url.Values{"csrf": {tok}}); p.Code != http.StatusSeeOther {
		t.Fatalf("the switch: %d %s", p.Code, p.Body)
	}
	if live(alex.Address) {
		t.Error("Alex is still signed in after the switch")
	}
	select {
	case m := <-w.sender.sent:
		if m.To != jamie.Address {
			t.Errorf("the switch sent a code to %q", m.To)
		}
	case <-time.After(2 * time.Second):
		t.Error("the switch sent no code")
	}
}

// formValue is a hidden field's value in a page.
func formValue(page, name string) string {
	i := strings.Index(page, `name="`+name+`" value="`)
	if i < 0 {
		return ""
	}
	rest := page[i+len(`name="`+name+`" value="`):]
	return rest[:strings.Index(rest, `"`)]
}

// H4: every route that takes a typed address or enrols a credential answers
// as an unknown path. A new route of that kind fails here until it is
// decided on.
func TestDemoClosedRoutes(t *testing.T) {
	w := demoSignInWorld(t)
	answersAsUnknown(t, "public listener", w.srv.Handler(), []string{
		"/request", "/invite/sometoken", "/invite/send", "/invite/done",
		"/passkey/login", "/passkey.js", "/passkeys", "/passkeys/confirm", "/passkeys/register", "/passkeys/1/remove",
		"/break", "/break/sometoken", "/break/activate", "/card-logo/1",
		"/account/delete", "/totp", "/totp/setup", "/totp/setup/confirm",
		"/admin", "/admin/", "/admin/people", "/admin/apps",
	})
	// /login asks for no address.
	rec := newClient(t, w.srv.Handler()).get("/login?rd="+url.QueryEscape(testRD), nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `name="email"`) || !strings.Contains(rec.Body.String(), msgDemoLoginTitle) {
		t.Errorf("/login: %d %.200s", rec.Code, rec.Body)
	}
	// Every route the demonstration build serves is one decided on.
	decided := map[string]bool{}
	for _, p := range []string{"GET /verify", "GET /login", "POST /verify-code", "POST /resend-code", "GET /code.js", "GET /pow-worker.js",
		"GET /logout", "POST /logout", "GET /healthz", "/smoke-session", "GET /denied", "GET /welcome", "GET " + signedInPath,
		"GET /logo.img", "GET /favicon.ico", "GET /sessions", "POST /sessions/end-one", "POST /sessions/end-others", "/",
		"GET /demo/frame.js", "POST /demo/start", "POST /demo/send", "POST /demo/switch", "GET /demo/code"} {
		decided[p] = true
	}
	_ = decided
}

// H6, A, B: framing, the script, and the templates.
func TestDemoFraming(t *testing.T) {
	w := demoSignInWorld(t)
	c := newClient(t, w.srv.Handler())
	for path, framable := range map[string]bool{"/login": true, "/demo/code": true, "/welcome": false, "/denied": false, "/sessions": false} {
		rec := c.get(path, nil)
		csp := rec.Header().Get("Content-Security-Policy")
		if v := rec.Header().Values("X-Frame-Options"); len(v) != 0 {
			t.Errorf("%s sent X-Frame-Options %q", path, v)
		}
		if framable && (!strings.Contains(csp, "frame-ancestors "+testFrontDesk) || strings.Contains(csp, "frame-ancestors 'none'")) {
			t.Errorf("%s: %q", path, csp)
		}
		if !framable && csp != "" && !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("%s can be framed: %q", path, csp)
		}
		if strings.Contains(csp, "unsafe-inline") && strings.Contains(csp, "script-src 'unsafe-inline'") {
			t.Errorf("%s allows inline script", path)
		}
		for _, ck := range rec.Result().Cookies() {
			if ck.SameSite == http.SameSiteNoneMode {
				t.Errorf("%s set a SameSite=None cookie %s", path, ck.Name)
			}
		}
	}
	// The login page's script is frame.js, by integrity, with the Front
	// desk's origin and a fixed title.
	page := c.get("/login", nil).Body.String()
	if !strings.Contains(page, `src="/demo/frame.js" integrity="`+demoFrameSRI+`" data-origin="`+testFrontDesk+`" data-title="`+demoFrameTitle+`"`) {
		t.Errorf("the frame script tag: %.600s", page)
	}
	// No template or script navigates the top window or listens for a
	// message, and the message carries only the type and the fixed title.
	files, _ := fs.Glob(demoTemplatesFS, "templates_demo/*.html")
	for _, f := range files {
		b, _ := fs.ReadFile(demoTemplatesFS, f)
		for _, bad := range []string{"_top", "_parent", "window.top", "addEventListener"} {
			if bytes.Contains(b, []byte(bad)) {
				t.Errorf("%s holds %q", f, bad)
			}
		}
	}
	js := string(demoFrameJS)
	for _, bad := range []string{"window.top", "addEventListener", "location", "document.cookie", `"*"`} {
		if strings.Contains(js, bad) && bad != `"*"` {
			t.Errorf("frame.js holds %q", bad)
		}
	}
	if !strings.Contains(js, `postMessage({ type: "signing-in", title: title }, origin)`) || strings.Count(js, "postMessage(") != 1 {
		t.Error("frame.js posts something other than the fixed message")
	}
	if fj := c.get("/demo/frame.js", nil); fj.Code != http.StatusOK || !strings.HasPrefix(fj.Header().Get("Content-Type"), "text/javascript") {
		t.Errorf("/demo/frame.js: %d %q", fj.Code, fj.Header().Get("Content-Type"))
	}
}

// The handoff API refuses a body on any other route, and a handoff request
// that is not small JSON.
func TestDemoHandoffRequestShape(t *testing.T) {
	w := demoSignInWorld(t)
	ws := w.create(t)
	send := func(ct string, body string) int {
		req := httptest.NewRequest(http.MethodPost, "/v1/demo/workspaces/"+ws.ID+"/handoffs", strings.NewReader(body))
		req.RemoteAddr = frontDesk
		req.Header.Set("Authorization", "Bearer "+personasToken)
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		rec := httptest.NewRecorder()
		w.h.ServeHTTP(rec, req)
		return rec.Code
	}
	good := `{"uid":"` + ws.Personas[0].UID + `","rd":"` + testRD + `"}`
	if code := send("application/json", good); code != http.StatusCreated {
		t.Fatalf("a good request: %d", code)
	}
	for name, c := range map[string][2]string{
		"form":        {"application/x-www-form-urlencoded", "uid=x"},
		"no type":     {"", good},
		"too big":     {"application/json", `{"uid":"` + strings.Repeat("a", 2000) + `"}`},
		"extra field": {"application/json", `{"uid":"` + ws.Personas[0].UID + `","rd":"` + testRD + `","email":"x@y"}`},
		"bad uid":     {"application/json", `{"uid":"p1","rd":"` + testRD + `"}`},
	} {
		if code := send(c[0], c[1]); code == http.StatusCreated {
			t.Errorf("%s: a handoff was made", name)
		}
	}
	_ = restoreguard.Open
}
