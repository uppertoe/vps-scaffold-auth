//go:build demo

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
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

// handoffFor asks the personas API for a handoff to persona i of team.
func (w *personasWorld) handoffFor(t *testing.T, team teamJSON, i int, rd string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"uid": team.Personas[i].UID, "rd": rd})
	req := httptest.NewRequest(http.MethodPost, "/v1/demo/workspaces/"+team.ID+"/handoffs", bytes.NewReader(body))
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

// ownPost posts a form from the sign-in host's own page. A post to
// /demo/send carries the form token from the browser's cookie, as the page's
// hidden field does, unless the form names its own.
func (w *personasWorld) ownPost(c *client, path string, form url.Values) *httptest.ResponseRecorder {
	if path == "/demo/send" && form == nil {
		form = url.Values{}
		for name, ck := range c.cookies {
			if strings.Contains(name, session.CSRFCookie) {
				form.Set("csrf", ck.Value)
			}
		}
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", w.srv.publicOrigin())
	return c.do(req)
}

// signInPersona signs a browser in as persona i of team through the handoff.
func (w *personasWorld) signInPersona(t *testing.T, c *client, team teamJSON, i int) {
	t.Helper()
	code, h := w.handoffFor(t, team, i, testRD)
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
// Front desk's exact origin, with its team as the session's team.
func TestDemoHandoffSignIn(t *testing.T) {
	w := demoSignInWorld(t)
	team := w.create(t)
	alex := team.Personas[0]
	code, h := w.handoffFor(t, team, 0, testRD)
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
	var got string
	for _, x := range w.srv.live.byID {
		if x.Email == alex.Address {
			got = x.Team
		}
	}
	if got != team.ID {
		t.Errorf("the persona's session has team %q, want %q", got, team.ID)
	}
	// Signed in: the code page sends the visitor on to the app.
	if rec := c.get("/demo/code", nil); rec.Code != http.StatusSeeOther {
		t.Errorf("a signed-in visitor on the code page: %d", rec.Code)
	}
}

// C: handoffs are checked, capped, limited, pruned and deleted with their
// team; a handoff for a revoked team signs nobody in (H5).
func TestDemoHandoffLimits(t *testing.T) {
	w := demoSignInWorld(t)
	team, other := w.create(t), w.create(t)
	for name, rd := range map[string]string{"another domain": "https://evil.example/", "http": "http://club.demo.test/", "a look-alike": "https://club.demo.test.evil.example/", "empty": ""} {
		if code, _ := w.handoffFor(t, team, 0, rd); code != http.StatusBadRequest {
			t.Errorf("rd %s: %d", name, code)
		}
	}
	// A destination SafeRedirect accepts under a wider DOMAIN, but outside
	// the demonstration's domain.
	w.srv.cfg.Domain = "test"
	if code, _ := w.handoffFor(t, team, 0, "https://club.other.test/"); code != http.StatusBadRequest {
		t.Errorf("a destination outside DEMO_DOMAIN: %d", code)
	}
	w.srv.cfg.Domain = "demo.test"
	// Another team's persona.
	mixed := team
	mixed.Personas = other.Personas
	if code, _ := w.handoffFor(t, mixed, 0, testRD); code != http.StatusNotFound {
		t.Errorf("another team's persona: %d", code)
	}
	for i := range demoMaxHandoffs {
		if code, _ := w.handoffFor(t, team, i%3, testRD); code != http.StatusCreated {
			t.Fatalf("handoff %d: %d", i, code)
		}
	}
	if code, _ := w.handoffFor(t, team, 0, testRD); code != http.StatusTooManyRequests {
		t.Errorf("over the cap: %d", code)
	}
	// Pruned once expired.
	later := w.srv.now().Add(demoHandoffTTL + time.Second)
	w.srv.now = func() time.Time { return later }
	if _, err := w.p.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	code, h := w.handoffFor(t, team, 0, testRD)
	if code != http.StatusCreated {
		t.Fatalf("after the prune: %d", code)
	}
	// Revoke deletes the team's handoffs.
	if err := w.p.Revoke(context.Background(), team.ID); err != nil {
		t.Fatal(err)
	}
	if rec := start(newClient(t, w.srv.Handler()), h, testFrontDesk); rec.Code != http.StatusGone {
		t.Errorf("a handoff of a revoked team: %d", rec.Code)
	}
	// The per-token hourly limit.
	w2 := demoSignInWorld(t)
	w2.srv.cfg.DemoMaxTeams = 100
	ws2 := w2.create(t)
	limited := 0
	for range handoffsPerHour + demoMaxHandoffs {
		code, h := w2.handoffFor(t, ws2, 0, testRD)
		if code == http.StatusTooManyRequests {
			limited++
			continue
		}
		_ = h
		// Spend every handoff, so that the team's cap of unused ones
		// never answers for the hourly limit.
		w2.st.PruneDemoHandoffs(context.Background(), w2.srv.now().Add(time.Hour), w2.srv.now().Add(time.Hour))
	}
	if code, _ := w2.handoffFor(t, ws2, 0, testRD); code != http.StatusTooManyRequests || limited == 0 {
		t.Errorf("past the hourly limit: %d", code)
	}
}

// H5: a revocation between /demo/send and /verify-code signs nobody in.
func TestDemoRevocationDuringSignIn(t *testing.T) {
	w := demoSignInWorld(t)
	team := w.create(t)
	c := newClient(t, w.srv.Handler())
	_, h := w.handoffFor(t, team, 0, testRD)
	start(c, h, testFrontDesk)
	w.sender.reset()
	w.ownPost(c, "/demo/send", nil)
	otp := w.sender.code()
	if err := w.p.Revoke(context.Background(), team.ID); err != nil {
		t.Fatal(err)
	}
	w.ownPost(c, "/verify-code", url.Values{"code": {otp}, "rd": {testRD}})
	for _, x := range w.srv.live.byID {
		if x.Email == team.Personas[0].Address {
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
	team := w.create(t)
	c := newClient(t, w.srv.Handler())
	w.signInPersona(t, c, team, 0)
	alex, jamie := team.Personas[0], team.Personas[1]
	_, h := w.handoffFor(t, team, 1, testRD)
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
		"/admin", "/admin/", "/admin/people", "/admin/apps", "/team",
	})
	// /login asks for no address.
	rec := newClient(t, w.srv.Handler()).get("/login?rd="+url.QueryEscape(testRD), nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `name="email"`) || !strings.Contains(rec.Body.String(), msgDemoLoginTitle) {
		t.Errorf("/login: %d %.200s", rec.Code, rec.Body)
	}
	// Every route the demonstration build registers is either closed (and
	// listed above) or decided on here; a new route fails until it is.
	decided := map[string]bool{}
	for _, p := range []string{"GET /verify", "GET /login", "POST /verify-code", "POST /resend-code", "GET /code.js", "GET /pow-worker.js",
		"GET /logout", "POST /logout", "GET /healthz", "/smoke-session", "GET /denied", "GET /welcome", "GET " + signedInPath,
		"GET /logo.img", "GET /favicon.ico", "GET /sessions", "POST /sessions/end-one", "POST /sessions/end-others", "/",
		"GET /demo/frame.js", "POST /demo/start", "POST /demo/send", "POST /demo/switch", "GET /demo/code"} {
		decided[p] = true
	}
	for _, p := range registeredRoutes(t) {
		path := p
		if _, rest, ok := strings.Cut(p, " "); ok {
			path = rest
		}
		// A pattern's {wildcards} are filled for the closed-route check.
		concrete := strings.NewReplacer("{token}", "x", "{id}", "1").Replace(path)
		if !decided[p] && !demoClosed(concrete) {
			t.Errorf("route %q is neither closed nor decided on for the demonstration build", p)
		}
	}
}

// registeredRoutes are the patterns routes and demoRoutes register, read
// from the source, so that a route added anywhere is seen.
func registeredRoutes(t *testing.T) []string {
	t.Helper()
	fset := token.NewFileSet()
	var out []string
	for _, f := range []string{"server.go", "signin_demo.go"} {
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || (fn.Name.Name != "routes" && fn.Name.Name != "demoRoutes") {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 2 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
					return true
				}
				if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					v, _ := strconv.Unquote(lit.Value)
					out = append(out, v)
					return true
				}
				// The one pattern that is not a literal: "GET "+signedInPath.
				if bin, ok := call.Args[0].(*ast.BinaryExpr); ok {
					lit, lok := bin.X.(*ast.BasicLit)
					id, iok := bin.Y.(*ast.Ident)
					if lok && iok && lit.Value == `"GET "` && id.Name == "signedInPath" {
						out = append(out, "GET "+signedInPath)
						return true
					}
				}
				t.Errorf("%s: a route whose pattern is not a string literal, which this check cannot read", fset.Position(call.Pos()))
				return true
			})
		}
	}
	if len(out) < 30 {
		t.Fatalf("found only %d routes; the walk is not seeing them", len(out))
	}
	return out
}

// signInPages are the pages the Front desk may frame, written out here so
// that the test does not take them from the code it tests.
var signInPages = map[string]bool{
	"/login": true, "/demo/start": true, "/demo/send": true, "/demo/code": true, "/demo/switch": true,
	"/verify-code": true, "/resend-code": true,
}

// H6, A, B: framing, the script, and the templates.
func TestDemoFraming(t *testing.T) {
	w := demoSignInWorld(t)
	c := newClient(t, w.srv.Handler())
	// Every registered route, by its own method: no X-Frame-Options, and
	// frame-ancestors naming the Front desk on the sign-in pages alone.
	for _, p := range registeredRoutes(t) {
		method, path, ok := strings.Cut(p, " ")
		if !ok {
			method, path = http.MethodGet, p
		}
		path = strings.NewReplacer("{token}", "x", "{id}", "1").Replace(path)
		if strings.HasSuffix(path, "/") && path != "/" {
			path += "x"
		}
		req := httptest.NewRequest(method, path, strings.NewReader(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := c.do(req)
		csp := rec.Header().Get("Content-Security-Policy")
		if v := rec.Header().Values("X-Frame-Options"); len(v) != 0 {
			t.Errorf("%s %s sent X-Frame-Options %q", method, path, v)
		}
		if signInPages[path] {
			if !strings.Contains(csp, "frame-ancestors "+testFrontDesk) || strings.Contains(csp, "frame-ancestors 'none'") {
				t.Errorf("%s %s (a sign-in page): %q", method, path, csp)
			}
		} else if !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "frame-ancestors "+testFrontDesk) {
			t.Errorf("%s %s may be framed: %q", method, path, csp)
		}
		if strings.Contains(csp, "'unsafe-inline'") && strings.Contains(csp, "script-src") && strings.Contains(csp[strings.Index(csp, "script-src"):], "'unsafe-inline'") {
			t.Errorf("%s %s allows inline script", method, path)
		}
		for _, ck := range rec.Result().Cookies() {
			if ck.SameSite == http.SameSiteNoneMode {
				t.Errorf("%s %s set a SameSite=None cookie %s", method, path, ck.Name)
			}
		}
	}
	// The login page's script is frame.js, by integrity, with the Front
	// desk's origin and a fixed title.
	page := html.UnescapeString(c.get("/login", nil).Body.String())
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
	// "*" appears once, in the guard that refuses it as a target origin.
	if strings.Count(js, `"*"`) != 1 || !strings.Contains(js, `origin === "*"`) {
		t.Error(`frame.js uses "*" other than in its guard against it`)
	}
	for _, bad := range []string{"window.top", "addEventListener", "location", "document.cookie"} {
		if strings.Contains(js, bad) {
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
	team := w.create(t)
	send := func(ct string, body string) int {
		req := httptest.NewRequest(http.MethodPost, "/v1/demo/workspaces/"+team.ID+"/handoffs", strings.NewReader(body))
		req.RemoteAddr = frontDesk
		req.Header.Set("Authorization", "Bearer "+personasToken)
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		rec := httptest.NewRecorder()
		w.h.ServeHTTP(rec, req)
		return rec.Code
	}
	good := `{"uid":"` + team.Personas[0].UID + `","rd":"` + testRD + `"}`
	if code := send("application/json", good); code != http.StatusCreated {
		t.Fatalf("a good request: %d", code)
	}
	for name, c := range map[string][2]string{
		"form":        {"application/x-www-form-urlencoded", "uid=x"},
		"no type":     {"", good},
		"too big":     {"application/json", `{"uid":"` + strings.Repeat("a", 2000) + `"}`},
		"extra field": {"application/json", `{"uid":"` + team.Personas[0].UID + `","rd":"` + testRD + `","email":"x@y"}`},
		"bad uid":     {"application/json", `{"uid":"p1","rd":"` + testRD + `"}`},
	} {
		if code := send(c[0], c[1]); code == http.StatusCreated {
			t.Errorf("%s: a handoff was made", name)
		}
	}
	_ = restoreguard.Open
}

// /demo/send needs the form token even from the host's own page, and even
// when the browser sends neither Origin nor Sec-Fetch-Site.
func TestDemoSendNeedsTheFormToken(t *testing.T) {
	w := demoSignInWorld(t)
	team := w.create(t)
	c := newClient(t, w.srv.Handler())
	_, h := w.handoffFor(t, team, 0, testRD)
	start(c, h, testFrontDesk)
	w.sender.reset()
	if rec := w.ownPost(c, "/demo/send", url.Values{"csrf": {"wrong"}}); rec.Code != http.StatusForbidden {
		t.Errorf("a wrong form token: %d", rec.Code)
	}
	bare := httptest.NewRequest(http.MethodPost, "/demo/send", strings.NewReader(""))
	bare.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if rec := c.do(bare); rec.Code != http.StatusForbidden {
		t.Errorf("no Origin, no Sec-Fetch-Site, no form token: %d", rec.Code)
	}
	select {
	case m := <-w.sender.sent:
		t.Fatalf("a code was sent to %s without the form token", m.To)
	case <-time.After(50 * time.Millisecond):
	}
}

// The sign-in state must name a handoff: a state another flow made, for a
// persona's address, neither sends a code nor shows the code page.
func TestDemoStateNamesItsHandoff(t *testing.T) {
	w := demoSignInWorld(t)
	team := w.create(t)
	c := newClient(t, w.srv.Handler())
	_, h := w.handoffFor(t, team, 0, testRD)
	start(c, h, testFrontDesk) // for the form token
	rec := httptest.NewRecorder()
	if err := w.srv.sessions.SetState(rec, session.State{Email: team.Personas[0].Address, Redirect: testRD}, time.Minute, w.srv.now()); err != nil {
		t.Fatal(err)
	}
	for _, ck := range rec.Result().Cookies() {
		c.cookies[ck.Name] = ck
	}
	if got := w.ownPost(c, "/demo/send", nil); got.Code != http.StatusGone {
		t.Errorf("/demo/send with a state that names no handoff: %d", got.Code)
	}
	// A state naming a nonce no used handoff carries.
	rec = httptest.NewRecorder()
	if err := w.srv.sessions.SetState(rec, session.State{Email: team.Personas[0].Address, Redirect: testRD, Handoff: "made-up-nonce"}, time.Minute, w.srv.now()); err != nil {
		t.Fatal(err)
	}
	for _, ck := range rec.Result().Cookies() {
		c.cookies[ck.Name] = ck
	}
	if got := w.ownPost(c, "/demo/send", nil); got.Code != http.StatusGone {
		t.Errorf("/demo/send with a state naming another nonce: %d", got.Code)
	}
	if got := c.get("/demo/code", nil); got.Code != http.StatusGone {
		t.Errorf("/demo/code with a state naming another nonce: %d", got.Code)
	}
	// A used handoff's nonce names its own persona only.
	_, h2 := w.handoffFor(t, team, 0, testRD)
	sum := sha256.Sum256([]byte(h2))
	if _, _, ok, err := w.st.ConsumeDemoHandoff(context.Background(), sum[:], "nonce-for-alex", w.srv.now()); err != nil || !ok {
		t.Fatalf("consume: %v %v", ok, err)
	}
	since := w.srv.now().Add(-time.Minute)
	if ok, _ := w.st.DemoHandoffStarted(context.Background(), "nonce-for-alex", team.Personas[0].Address, since); !ok {
		t.Error("the nonce does not name its own persona")
	}
	if ok, _ := w.st.DemoHandoffStarted(context.Background(), "nonce-for-alex", team.Personas[1].Address, since); ok {
		t.Error("a nonce from Alex's handoff names Jamie")
	}
	// A used handoff cannot be used again, with any nonce.
	if _, _, ok, _ := w.st.ConsumeDemoHandoff(context.Background(), sum[:], "another-nonce", w.srv.now()); ok {
		t.Error("a used handoff was used again")
	}
	if got := c.get("/demo/code", nil); got.Code != http.StatusGone {
		t.Errorf("/demo/code with a state that names no handoff: %d", got.Code)
	}
}

// The demonstration's code page loads code.js, under a policy that allows
// it, and carries the proof of work while the site is paused.
func TestDemoCodePageLoadsCodeJS(t *testing.T) {
	w := demoSignInWorld(t)
	w.srv.cfg.OTPPoWBits = 1
	w.srv.cfg.OTPMaxDailyWrongSite = 1
	team := w.create(t)
	c := newClient(t, w.srv.Handler())
	_, h := w.handoffFor(t, team, 0, testRD)
	start(c, h, testFrontDesk)
	w.ownPost(c, "/demo/send", nil)
	w.ownPost(c, "/verify-code", url.Values{"code": {"000000"}, "rd": {testRD}}) // spends the site's one wrong code
	page := c.get("/demo/code", nil)
	body := page.Body.String()
	if !strings.Contains(body, `<script src="/code.js" defer></script>`) || !strings.Contains(page.Header().Get("Content-Security-Policy"), "/code.js") {
		t.Errorf("the code page does not load code.js: %q", page.Header().Get("Content-Security-Policy"))
	}
	if !strings.Contains(body, `name="pow"`) {
		t.Error("the code page carries no proof of work while the site is paused")
	}
}

// An expired handoff that the sweeper has not yet pruned is refused, and so
// is one whose team is past its expiry.
func TestDemoExpiredHandoffIsRefused(t *testing.T) {
	w := demoSignInWorld(t)
	team := w.create(t)
	_, h := w.handoffFor(t, team, 0, testRD)
	start0 := w.srv.now()
	w.srv.now = func() time.Time { return start0.Add(demoHandoffTTL + time.Second) }
	if rec := start(newClient(t, w.srv.Handler()), h, testFrontDesk); rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), msgDemoHandoffGone) {
		t.Errorf("an expired, unpruned handoff: %d", rec.Code)
	}
	// A team past its expiry, before the sweeper has revoked it.
	w.srv.now = func() time.Time { return start0 }
	w.srv.cfg.DemoTeamMaxAge = time.Minute
	ws2 := w.create(t)
	_, h2 := w.handoffFor(t, ws2, 0, testRD)
	w.srv.now = func() time.Time { return start0.Add(time.Minute + time.Second) }
	if rec := start(newClient(t, w.srv.Handler()), h2, testFrontDesk); rec.Code != http.StatusGone {
		t.Errorf("a handoff for an expired team: %d", rec.Code)
	}
}

// A persona's address never reaches the log: logValue names it as a persona.
func TestDemoRedactsPersonaAddresses(t *testing.T) {
	for v, want := range map[string]string{
		"alex.morgan.abcdefghij@demo.example.invalid": "(a persona)",
		"ALEX.MORGAN.ABCDEFGHIJ@DEMO.EXAMPLE.INVALID": "(a persona)",
		"amy@example.com": "amy@example.com",
	} {
		if got := logValue(v); got != want {
			t.Errorf("logValue(%q) = %q, want %q", v, got, want)
		}
	}
}

// /demo/send and /demo/switch refuse a post from another origin, even with
// a good form token.
func TestDemoSendAndSwitchAreSameOrigin(t *testing.T) {
	w := demoSignInWorld(t)
	team := w.create(t)
	c := newClient(t, w.srv.Handler())
	w.signInPersona(t, c, team, 0)
	_, h := w.handoffFor(t, team, 1, testRD)
	page := start(c, h, testFrontDesk)
	tok := formValue(page.Body.String(), "csrf")
	for _, path := range []string{"/demo/send", "/demo/switch"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(url.Values{"csrf": {tok}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://evil.example")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		if rec := c.do(req); rec.Code != http.StatusForbidden {
			t.Errorf("%s from another origin: %d", path, rec.Code)
		}
	}
	for _, x := range w.srv.live.byID {
		if x.Email == team.Personas[0].Address {
			return
		}
	}
	t.Error("a cross-origin switch signed Alex out")
}
