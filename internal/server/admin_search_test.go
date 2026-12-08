package server

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// searchWorld is a test server with one of each kind to find, and an
// administrator signed in.
func searchWorld(t *testing.T) (*Server, *client, *captureSender, int64) {
	t.Helper()
	srv, sender := testServer(t)
	ctx := context.Background()
	st := srv.store
	if err := st.CreateGroupOfKind(ctx, "fellows", "Fellows", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddGroupMembers(ctx, "fellows", []string{"fellow.one@example.org"}); err != nil {
		t.Fatal(err)
	}
	mustAssign(t, srv, store.RoleAssignment{App: staffHarnessApp, Role: "user", Kind: store.AssignPerson, Ref: "direct.person@ux.edu.example", How: store.AssignedByAdmin})
	now := srv.now()
	if _, err := st.CreateInvitations(ctx, []store.Invitation{{Email: "invitee@ux.edu.example", App: staffHarnessApp, Role: "user", TokenHash: "h1",
		CreatedBy: "admin@example.com", CreatedAt: now, SentAt: now, ExpiresAt: now.Add(14 * 24 * time.Hour)}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAppAccess(ctx, store.AppAccess{Email: "seen.person@example.net", Host: "harness.example.com", Bucket: now.Unix() / 3600, CreatedAt: now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	card, err := st.CreateBreakGlassCode(ctx, store.BreakGlassCode{Label: "Workshop 3 first-aid kit", App: staffHarnessApp, Role: "user", TokenEnc: "e1", TokenHash: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	// Someone signed in now.
	loginAs(t, newClient(t, srv.Handler()), sender, "someone.here@example.com", nil)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	return srv, c, sender, card
}

// searchJSON runs the live search and decodes it.
func searchJSON(t *testing.T, c *client, q string) searchResults {
	t.Helper()
	rec := c.get(searchHref(q, "")+"", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("search page %q = %d", q, rec.Code)
	}
	rec = c.get(strings.Replace(searchHref(q, ""), searchPath, searchJSONPath, 1), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("search.json %q = %d", q, rec.Code)
	}
	var res searchResults
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("search.json %q: %v", q, err)
	}
	return res
}

func searchFind(res searchResults, kind string) *searchGroup {
	for i := range res.Groups {
		if res.Groups[i].Kind == kind {
			return &res.Groups[i]
		}
	}
	return nil
}

func searchHas(g *searchGroup, name, context, href string) bool {
	if g == nil {
		return false
	}
	for _, it := range g.Items {
		if it.Name == name && it.Context == context && it.Href == href {
			return true
		}
	}
	return false
}

// Each kind is found by part of its name, ignoring case, with the line
// under it and a link to its page.
func TestSearchFindsEachKind(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, c, _, card := searchWorld(t)
	_ = srv
	for _, tc := range []struct {
		q, kind, name, context, href string
	}{
		{"FELLOW", searchPeople, "fellow.one@example.org", "On the list Fellows", "/admin/people?email=fellow.one%40example.org"},
		{"fell", searchGroups, "Fellows", msgSearchListOne, "/admin/groups/fellows"},
		{"direct", searchPeople, "direct.person@ux.edu.example", "Given a role in harness directly", "/admin/people?email=direct.person%40ux.edu.example"},
		{"invitee", searchPeople, "invitee@ux.edu.example", "Invited to harness", "/admin/people?email=invitee%40ux.edu.example"},
		{"someone", searchPeople, "someone.here@example.com", msgSearchSignedIn, "/admin/people?email=someone.here%40example.com"},
		{"seen.per", searchPeople, "seen.person@example.net", fmt.Sprintf(msgSearchLastUsed, srv.longDate(srv.now().Add(-time.Hour))), "/admin/people?email=seen.person%40example.net"},
		{"Harn", searchApps, "harness", "harness.example.com", "/admin/apps/harness"},
		{"harness", searchGroups, staffHarnessGroup, "Everyone at @example.com", "/admin/groups/" + staffHarnessGroup},
		{"workshop 3", searchCards, "Workshop 3 first-aid kit", "Opens harness", fmt.Sprintf("/admin/break/%d", card)},
	} {
		res := searchJSON(t, c, tc.q)
		if !searchHas(searchFind(res, tc.kind), tc.name, tc.context, tc.href) {
			t.Errorf("search %q: no %s result %q (%q, %s); got %+v", tc.q, tc.kind, tc.name, tc.context, tc.href, res.Groups)
		}
		// The page lists the same result as a link.
		body := html.UnescapeString(c.get(searchHref(tc.q, ""), nil).Body.String())
		if !strings.Contains(body, `href="`+tc.href+`"`) || !strings.Contains(body, "<b>"+tc.name+"</b>") {
			t.Errorf("search page %q lacks %s", tc.q, tc.href)
		}
	}
	// A domain group is found by its domain too, and the groups are listed
	// under their heading.
	if g := searchFind(searchJSON(t, c, "example.com"), searchGroups); g == nil || g.Head != msgSearchHeadGroups {
		t.Error("a domain group is not found by its domain")
	}
	// Nothing matches.
	res := searchJSON(t, c, "zzzz")
	if res.Count != 0 || len(res.Groups) != 0 || res.Open != nil {
		t.Errorf("zzzz found %+v", res)
	}
	body := html.UnescapeString(c.get(searchHref("zzzz", ""), nil).Body.String())
	if !strings.Contains(body, fmt.Sprintf(msgSearchNone, "zzzz")) {
		t.Error("the page does not say nothing matched")
	}
	// The query is matched as text: % and _ match only themselves.
	for _, q := range []string{"%", "_"} {
		if res := searchJSON(t, c, q); res.Count != 0 {
			t.Errorf("%q found %+v", q, res.Groups)
		}
	}
	// No query: the page explains, and the lookup finds nothing.
	if body := c.get(searchPath, nil).Body.String(); !strings.Contains(body, msgSearchStart) {
		t.Error("the empty search page lacks its line")
	}
	if res := searchJSON(t, c, ""); res.Count != 0 || res.Groups == nil {
		t.Errorf("empty query = %+v", res)
	}
}

// A whole address is always offered first, as Open {address}, whether the
// gateway knows it or not; it is not listed again under People.
func TestSearchEmailShortcut(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, c, _, _ := searchWorld(t)
	res := searchJSON(t, c, " Nobody.Here@Elsewhere.org ")
	if res.Open == nil || res.Open.Name != "Open nobody.here@elsewhere.org" || res.Open.Href != "/admin/people?email=nobody.here%40elsewhere.org" || res.Open.Context != msgSearchUnseen {
		t.Fatalf("unseen address: open = %+v", res.Open)
	}
	if res.Count != 1 {
		t.Errorf("count = %d", res.Count)
	}
	res = searchJSON(t, c, "fellow.one@example.org")
	if res.Open == nil || res.Open.Context != "On the list Fellows" {
		t.Fatalf("known address: open = %+v", res.Open)
	}
	if g := searchFind(res, searchPeople); g != nil {
		t.Errorf("the address is listed again under People: %+v", g)
	}
	body := c.get(searchHref("fellow.one@example.org", ""), nil).Body.String()
	open, first := strings.Index(body, `class="sx-row sx-openrow" href="/admin/people?email=fellow.one%40example.org"`), strings.Index(body, `class="sx-res"`)
	if open < 0 || (first >= 0 && first < open) {
		t.Error("the page does not offer the address first")
	}
	// Part of an address is not offered.
	if res := searchJSON(t, c, "fellow.one@"); res.Open != nil {
		t.Errorf("part of an address offered: %+v", res.Open)
	}
}

// Each kind lists at most eight, with Show all to a page that lists them
// all; that page returns to every kind.
func TestSearchCaps(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, c, _, _ := searchWorld(t)
	var many []string
	for i := 0; i < 12; i++ {
		many = append(many, fmt.Sprintf("capped%02d@example.org", i))
	}
	if _, err := srv.store.AddGroupMembers(context.Background(), "fellows", many); err != nil {
		t.Fatal(err)
	}
	res := searchJSON(t, c, "capped")
	g := searchFind(res, searchPeople)
	if g == nil || g.Total != 12 || len(g.Items) != searchCap || g.More != "/admin/search?in=people&q=capped" || g.MoreText != "Show all 12" {
		t.Fatalf("people = %+v", g)
	}
	if res.Count != searchCap {
		t.Errorf("count = %d", res.Count)
	}
	body := html.UnescapeString(c.get(searchHref("capped", ""), nil).Body.String())
	if strings.Count(body, `<li><a class="sx-row"`) != searchCap || !strings.Contains(body, `<a class="sx-more" href="/admin/search?in=people&q=capped">Show all 12 →</a>`) {
		t.Error("the page does not cap People at eight with Show all")
	}
	body = html.UnescapeString(c.get("/admin/search?in=people&q=capped", nil).Body.String())
	if strings.Count(body, `<li><a class="sx-row"`) != 12 || strings.Contains(body, `class="sx-more"`) || !strings.Contains(body, `<a class="back" href="/admin/search?q=capped">← `+msgSearchAllKinds+`</a>`) {
		t.Error("Show all does not list all twelve with a way back")
	}
	// The live search never lists more than the cap of one kind.
	if rec := c.get("/admin/search.json?in=people&q=capped", nil); strings.Count(rec.Body.String(), `"kind":"person"`) != searchCap {
		t.Error("search.json lists more than the cap")
	}
}

// Only an administrator reaches the page, the lookup or the script.
func TestSearchIsAdminOnly(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, sender, _ := searchWorld(t)
	anon := newClient(t, srv.Handler())
	staff := newClient(t, srv.Handler())
	loginAs(t, staff, sender, "staff.person@example.com", nil)
	for _, p := range []string{"/admin/search?q=fell", "/admin/search.json?q=fell", "/admin/search.js"} {
		rec := anon.get(p, nil)
		if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login?") || strings.Contains(rec.Body.String(), "fellow") {
			t.Errorf("signed out %s = %d %s", p, rec.Code, rec.Header().Get("Location"))
		}
		rec = staff.get(p, nil)
		if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/denied?") || strings.Contains(rec.Body.String(), "fellow") {
			t.Errorf("staff %s = %d %s", p, rec.Code, rec.Header().Get("Location"))
		}
	}
}

// search.json is an object of plain text and paths, sent as JSON that no
// other origin may read, and refused to a request from another site.
func TestSearchJSONShapeAndHeaders(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, c, _, _ := searchWorld(t)
	if err := srv.store.CreateGroupOfKind(context.Background(), "odd", `<img src=x onerror=alert(1)>`, store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	rec := c.get("/admin/search.json?q=img", nil)
	h := rec.Header()
	if rec.Code != http.StatusOK || h.Get("Content-Type") != "application/json; charset=utf-8" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Cache-Control") != "no-store" || h.Get("Cross-Origin-Resource-Policy") != "same-origin" {
		t.Errorf("headers = %d %v", rec.Code, h)
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			t.Errorf("search.json sends %s", k)
		}
	}
	body := rec.Body.String()
	if !strings.HasPrefix(body, "{") || strings.Contains(body, "<") {
		t.Errorf("body is not an object of escaped text: %s", body)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &top); err != nil {
		t.Fatal(err)
	}
	for k := range top {
		if !map[string]bool{"q": true, "open": true, "groups": true, "count": true, "all": true, "allText": true}[k] {
			t.Errorf("unexpected field %q", k)
		}
	}
	// Every result's fields, and every address a path under /admin/.
	var raw struct {
		Groups []struct {
			Items []map[string]any `json:"items"`
		} `json:"groups"`
	}
	json.Unmarshal(rec.Body.Bytes(), &raw)
	for _, g := range raw.Groups {
		for _, it := range g.Items {
			for k := range it {
				if !map[string]bool{"kind": true, "name": true, "context": true, "href": true, "letters": true, "tile": true}[k] {
					t.Errorf("unexpected item field %q", k)
				}
			}
			if href, _ := it["href"].(string); !strings.HasPrefix(href, "/admin/") {
				t.Errorf("href %q", href)
			}
		}
	}
	// The lookup shows nothing the page does not: every result on it is on
	// the page.
	res := searchJSON(t, c, "e")
	page := html.UnescapeString(c.get(searchHref("e", ""), nil).Body.String())
	for _, g := range res.Groups {
		for _, it := range g.Items {
			if !strings.Contains(page, `href="`+it.Href+`"`) || !strings.Contains(page, "<b>"+it.Name+"</b>") {
				t.Errorf("search.json shows %s, which the page does not", it.Href)
			}
		}
	}
	// A request a browser marks as from another site, or a sibling app's
	// host, is refused; the page's own is answered.
	for site, want := range map[string]int{"cross-site": 403, "same-site": 403, "same-origin": 200} {
		if rec := c.get("/admin/search.json?q=fell", map[string]string{"Sec-Fetch-Site": site}); rec.Code != want {
			t.Errorf("Sec-Fetch-Site %s = %d, want %d", site, rec.Code, want)
		}
	}
}

// The query is escaped in every box and line it appears in.
func TestSearchEscapesTheQuery(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, c, _, _ := searchWorld(t)
	q := `"><script>alert(1)</script>`
	body := c.get(searchHref(q, ""), nil).Body.String()
	if strings.Contains(body, "<script>alert") || !strings.Contains(body, `value="&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"`) {
		t.Error("the query is not escaped in the box")
	}
	if !strings.Contains(body, "No person, app, group or card matches “&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;”.") {
		t.Error("the query is not escaped in the empty line")
	}
	// A long query is cut, and control characters dropped.
	res := searchJSON(t, c, strings.Repeat("a", 300)+"\x00")
	if len([]rune(res.Query)) != searchMaxQuery {
		t.Errorf("query of %d characters kept", len([]rune(res.Query)))
	}
}

// cspDirectives parses a policy into its directives.
func cspDirectives(csp string) map[string][]string {
	out := map[string][]string{}
	for _, d := range strings.Split(csp, ";") {
		if f := strings.Fields(d); len(f) > 0 {
			out[f[0]] = f[1:]
		}
	}
	return out
}

// Every admin page with the shell allows search.js and the lookup by
// their exact addresses and nothing else beyond its own hashed script;
// the public pages, the images and the lookup itself are unchanged.
func TestSearchCSP(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, c, _, card := searchWorld(t)
	want := "https://auth.example.com/admin/search.js"
	pages := []string{"/admin/", "/admin/people", "/admin/people?email=fellow.one@example.org", "/admin/apps", "/admin/apps/" + staffHarnessApp,
		"/admin/invitations", "/admin/invitations/new", "/admin/groups", "/admin/groups/new", "/admin/groups/fellows", "/admin/groups/" + staffHarnessGroup,
		"/admin/access", "/admin/audit", "/admin/break", "/admin/break/new", fmt.Sprintf("/admin/break/%d", card), "/admin/break/designs",
		"/admin/break/designs/new", "/admin/settings", "/admin/totp", "/admin/sessions", "/admin/search", "/admin/search?q=fell"}
	for _, p := range pages {
		rec := c.get(p, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("%s = %d", p, rec.Code)
			continue
		}
		csp := rec.Header().Get("Content-Security-Policy")
		d := cspDirectives(csp)
		if !strings.HasPrefix(csp, srv.csp+"; font-src 'self'; script-src ") || strings.Join(d["default-src"], " ") != "'none'" ||
			strings.Join(d["frame-ancestors"], " ") != "'none'" || strings.Join(d["connect-src"], " ") != "https://auth.example.com/admin/search.json" {
			t.Errorf("%s CSP = %q", p, csp)
		}
		script := d["script-src"]
		if len(script) == 0 || script[len(script)-1] != want {
			t.Errorf("%s script-src = %v", p, script)
		}
		for _, src := range script[:len(script)-1] {
			if !strings.HasPrefix(src, "'sha256-") {
				t.Errorf("%s script-src allows %s", p, src)
			}
		}
		if strings.Contains(csp, "unsafe-eval") || strings.Contains(strings.Join(script, " "), "unsafe-inline") || strings.Contains(csp, "'self' https://auth") {
			t.Errorf("%s CSP = %q", p, csp)
		}
		body := html.UnescapeString(rec.Body.String())
		if !strings.Contains(body, `<script src="`+searchScriptSrc()+`" integrity="`+searchScriptIntegrity+`" defer`) {
			t.Errorf("%s does not load search.js", p)
		}
		if !strings.Contains(body, `<form class="sx sx-side" method="get" action="/admin/search" role="search" data-sx>`) || !strings.Contains(body, `<a class="sxbtn" href="/admin/search"`) {
			t.Errorf("%s lacks the search box or the phone's search button", p)
		}
	}
	// The JSON, the script, images and the public pages keep the site-wide
	// policy, with no script and no lookup.
	anon := newClient(t, srv.Handler())
	for _, p := range []string{"/admin/search.json?q=fell", searchScriptSrc(), "/admin/break/preview.svg"} {
		if csp := c.get(p, nil).Header().Get("Content-Security-Policy"); strings.Contains(csp, "script-src") || strings.Contains(csp, "connect-src") {
			t.Errorf("%s CSP = %q", p, csp)
		}
	}
	for _, p := range []string{"/login", "/denied", "/healthz", "/admin/"} {
		rec := anon.get(p, nil)
		if csp := rec.Header().Get("Content-Security-Policy"); csp != srv.csp || strings.Contains(rec.Body.String(), "search.js") {
			t.Errorf("public %s CSP = %q", p, csp)
		}
	}
}

// The policy names the gateway's own origin, lowercased. An AUTH_PUBLIC_URL
// without a usable origin, a wildcard among them, is refused at start, so
// the policy has no fallback to 'self'.
func TestSearchCSPOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://Auth.Example.com":       "https://auth.example.com",
		"http://127.0.0.1:8791":          "http://127.0.0.1:8791",
		"https://auth.example.com/":      "https://auth.example.com",
		"https://auth.example.com/x":     "",
		"https://auth.example.com#":      "",
		"https://auth.example.com?":      "",
		"https://auth.*.example.com":     "",
		"https://auth.example.com:99999": "",
		"https://[::1]:8443":             "https://[::1]:8443",
		"":                               "",
		"javascript:alert(1)":            "",
		"https://u:p@auth.example":       "",
		"auth.example.com":               "",
		"https://*":                      "",
		"https://*.example.com":          "",
		"https://auth.example.com:*":     "",
		"https://auth.example.com;x":     "",
		"https://auth.example.com?q":     "",
		"https://auth.example.com#f":     "",
		"https://auth.example.com 'x":    "",
		"https:///admin":                 "",
		"ftp://auth.example.com":         "",
	} {
		if got := originOf(in); got != want {
			t.Errorf("originOf(%q) = %q, want %q", in, got, want)
		}
		if err := config.ValidPublicURL(in); (err == nil) != (want != "") {
			t.Errorf("ValidPublicURL(%q) = %v, want ok %v", in, err, want != "")
		}
	}
	srv, _ := testServer(t)
	if csp := srv.adminCSP(""); !strings.HasSuffix(csp, "; script-src https://auth.example.com/admin/search.js; connect-src https://auth.example.com/admin/search.json") || strings.Contains(csp, "script-src 'self'") {
		t.Errorf("admin CSP = %q", csp)
	}
	// An explicit default port gives the policy the same origin as the
	// origin check and the passkey check, which a browser treats as the
	// same source.
	cfg := *srv.cfg
	cfg.PublicURL = "https://Auth.example.com:443"
	withPort, err := New(&cfg, srv.store, &captureSender{})
	if err != nil {
		t.Fatal(err)
	}
	if csp := withPort.adminCSP(""); !strings.HasSuffix(csp, "; script-src https://auth.example.com/admin/search.js; connect-src https://auth.example.com/admin/search.json") || withPort.publicOrigin() != "https://auth.example.com" {
		t.Errorf("with :443, admin CSP = %q and origin %q", csp, withPort.publicOrigin())
	}
	for _, bad := range []string{"", "https://*", "https://*.example.com", "auth.example.com"} {
		cfg := *srv.cfg
		cfg.PublicURL = bad
		if _, err := New(&cfg, srv.store, &captureSender{}); err == nil {
			t.Errorf("New accepted AUTH_PUBLIC_URL %q", bad)
		}
	}
}

// search.js is served as JavaScript, kept a year at its version, and its
// version and integrity are its hashes.
func TestSearchScriptServed(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, c, _, _ := searchWorld(t)
	rec := c.get(searchScriptSrc(), nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "text/javascript; charset=utf-8" || rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("Cache-Control") != "private, max-age=31536000, immutable" {
		t.Fatalf("search.js = %d %v", rec.Code, rec.Header())
	}
	b := rec.Body.Bytes()
	sum, sri := sha256.Sum256(b), sha512.Sum384(b)
	if hex.EncodeToString(sum[:])[:16] != searchScriptVersion || "sha384-"+base64.StdEncoding.EncodeToString(sri[:]) != searchScriptIntegrity {
		t.Error("the version or integrity is not the served script's hash")
	}
	if rec := c.get(searchScriptPath+"?v=old", nil); rec.Header().Get("Cache-Control") != "no-cache" {
		t.Errorf("another version is kept: %q", rec.Header().Get("Cache-Control"))
	}
	if len(b) > 12<<10 {
		t.Errorf("search.js is %d bytes", len(b))
	}
}

// search.js builds no markup from text: no HTML parsing, no eval, no
// inline handlers, and every address checked before use.
func TestSearchScriptLint(t *testing.T) {
	b, err := os.ReadFile("static/search.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "Function(",
		"javascript:", "DOMParser", "createContextualFragment", "srcdoc", ".onclick", ".onload", `setAttribute("on`, "setTimeout(\"", "setTimeout('"} {
		if strings.Contains(src, bad) {
			t.Errorf("search.js uses %s", bad)
		}
	}
	// Every href it sets passes safeHref.
	for _, m := range regexp.MustCompile(`setAttribute\("href", ([^)]*)\)|\.href = ([^;]*);|location\.assign\(([^)]*)\)`).FindAllStringSubmatch(src, -1) {
		arg := m[1] + m[2] + m[3]
		if arg != "href" && arg != `"/admin/search"` {
			t.Errorf("search.js sets an address from %q", arg)
		}
	}
	// What safeHref accepts is tested by running it (TestSearchSafeHrefInNode).
	if !strings.Contains(src, "function safeHref(h) {") {
		t.Error("search.js has no safeHref")
	}
}

// Without a script, the shell's box is a form that reaches the results.
func TestSearchWorksWithoutScript(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, c, _, _ := searchWorld(t)
	body := c.get("/admin/groups", nil).Body.String()
	form := regexp.MustCompile(`(?s)<form class="sx sx-side" method="get" action="(/admin/search)" role="search" data-sx>.*?<input id="sx-side" type="search" name="(q)"`).FindStringSubmatch(body)
	if form == nil {
		t.Fatal("the sidebar's search is not a GET form with q")
	}
	rec := c.get(form[1]+"?"+form[2]+"=fell", nil)
	page := html.UnescapeString(rec.Body.String())
	if rec.Code != http.StatusOK || !strings.Contains(page, `<h2 id="sx-h-groups">`+msgSearchHeadGroups) || !strings.Contains(page, `<a class="sx-row" href="/admin/groups/fellows">`) {
		t.Error("the form's results page does not list the results")
	}
	if !strings.Contains(page, `value="fell"`) {
		t.Error("the results page does not keep the query in its box")
	}
}

// safeHref in search.js, the guard on every address a live result opens, is
// run as written by node against the addresses it must keep and refuse
// (testdata/safehref_test.js). Without node the test is skipped, except in
// CI, where node is always present, so the check cannot pass by being left
// out.
func TestSearchSafeHrefInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is not installed in CI")
		}
		t.Skip("node is not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, filepath.Join("testdata", "safehref_test.js"), filepath.Join("static", "search.js")).CombinedOutput()
	if err != nil {
		t.Fatalf("safeHref: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
