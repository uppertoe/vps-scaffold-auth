package server

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// sideNav is the sidebar of an admin page: from its opening tag to its end.
func sideNav(t *testing.T, page string) string {
	t.Helper()
	i := strings.Index(page, `<nav class="side" id="adminnav"`)
	if i < 0 {
		return ""
	}
	j := strings.Index(page[i:], "</nav>")
	if j < 0 {
		t.Fatal("the sidebar is not closed")
	}
	return page[i : i+j]
}

// Every admin page is drawn inside the shell: the sidebar names the six
// sections and the Settings gear, each linked to its page, and exactly one
// of them is marked as the current page, the one the page belongs to. A
// section of several pages shows them as sub-tabs, one of them current.
func TestEveryAdminPageIsInTheShell(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	manifest := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(manifest, []byte(testCardManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, _, c := setupServer(t, func(cfg *config.Config) {
		cfg.AppRolesFile = manifest
		cfg.MemberReaders = []config.MemberReader{{App: "digest", Token: digestToken, Groups: []string{"coordinators"}}}
	})
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "notebook", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	if err := srv.store.CreateGroup(t.Context(), "coordinators", ""); err != nil {
		t.Fatal(err)
	}
	card, _ := newCard(t, srv, c, "Workshop 3", "/")
	design := strconv.FormatInt(firstDesign(t, srv).ID, 10)

	sections := []struct{ label, href string }{
		{"Home", "/admin/"},
		{"People", "/admin/people"},
		{"Apps", "/admin/apps"},
		{"Groups", "/admin/groups"},
		{"Break-glass cards", "/admin/break"},
		{"Activity", "/admin/access"},
	}
	// Each page, the link marked current in the sidebar, and the sub-tab
	// marked current, if the section has sub-tabs.
	pages := []struct{ path, current, tab string }{
		{"/admin/", "/admin/", ""},
		{"/admin/people", "/admin/people", "/admin/people"},
		{"/admin/people?email=someone%40example.com", "/admin/people", "/admin/people"},
		{"/admin/invitations", "/admin/people", "/admin/invitations"},
		{"/admin/invitations/new", "/admin/people", "/admin/invitations"},
		{"/admin/sessions", "/admin/people", "/admin/sessions"},
		{"/admin/apps", "/admin/apps", ""},
		{"/admin/apps/notebook", "/admin/apps", ""},
		{"/admin/groups", "/admin/groups", "/admin/groups"},
		{"/admin/groups/new", "/admin/groups", "/admin/groups/new"},
		{"/admin/groups/staff", "/admin/groups", "/admin/groups"},
		{"/admin/break", "/admin/break", "/admin/break"},
		{"/admin/break/new", "/admin/break", "/admin/break"},
		{"/admin/break/" + strconv.FormatInt(card, 10), "/admin/break", "/admin/break"},
		{"/admin/break/designs", "/admin/break", "/admin/break/designs"},
		{"/admin/break/designs/new", "/admin/break", "/admin/break/designs"},
		{"/admin/break/designs/" + design, "/admin/break", "/admin/break/designs"},
		{"/admin/access", "/admin/access", "/admin/access"},
		{"/admin/audit", "/admin/access", "/admin/audit"},
		{"/admin/settings", "/admin/settings", "/admin/settings"},
		{"/admin/totp", "/admin/settings", "/admin/totp"},
		{"/admin/app-feeds", "/admin/settings", "/admin/app-feeds"},
	}
	for _, p := range pages {
		rec := c.get(p.path, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("%s = %d", p.path, rec.Code)
			continue
		}
		body := rec.Body.String()
		nav := sideNav(t, body)
		if nav == "" {
			t.Errorf("%s is not drawn in the shell", p.path)
			continue
		}
		for _, s := range sections {
			if !strings.Contains(nav, `<a href="`+s.href+`"`) || !strings.Contains(nav, "</svg>"+s.label) {
				t.Errorf("%s: the sidebar does not link %s to %s", p.path, s.label, s.href)
			}
		}
		if !strings.Contains(nav, `<a class="gear" href="/admin/settings"`) || !strings.Contains(nav, `<span class="vh">Settings</span>`) {
			t.Errorf("%s: the sidebar has no Settings gear", p.path)
		}
		if n := strings.Count(nav, `aria-current="page"`); n != 1 {
			t.Errorf("%s: %d sidebar items are marked current, want 1", p.path, n)
		}
		if !strings.Contains(nav, `href="`+p.current+`" aria-current="page"`) {
			t.Errorf("%s: the sidebar does not mark %s as current", p.path, p.current)
		}
		tabs := ""
		if i := strings.Index(body, `<nav class="subtabs"`); i >= 0 {
			tabs = body[i : i+strings.Index(body[i:], "</nav>")]
		}
		switch {
		case p.tab == "" && tabs != "":
			t.Errorf("%s shows sub-tabs", p.path)
		case p.tab != "" && strings.Count(tabs, "aria-current=") != 1:
			t.Errorf("%s: %d sub-tabs are marked current, want 1", p.path, strings.Count(tabs, "aria-current="))
		case p.tab != "" && !strings.Contains(tabs, `href="`+p.tab+`" aria-current=`):
			t.Errorf("%s: the sub-tab %s is not marked current", p.path, p.tab)
		}
	}

	// A message page belongs to the section of the address it answers.
	rec := c.postForm("/admin/groups", url.Values{"csrf": {csrfOf(t, c, "/admin/groups/new")}, "name": {"Not a name!"}})
	if rec.Code != http.StatusBadRequest || !strings.Contains(sideNav(t, rec.Body.String()), `<a href="/admin/groups" aria-current="page">`) {
		t.Errorf("the message page after a refused group = %d, not under Groups", rec.Code)
	}
}

// The admin pages' fonts are served from this host, under the admin door,
// and the admin pages' policy allows fonts from this host only.
func TestAdminFontsServedFromSelf(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	anon := newClient(t, srv.Handler())
	if rec := anon.get("/admin/fonts/plus-jakarta-sans-2.071-latin.woff2", nil); rec.Code != http.StatusFound {
		t.Errorf("a font without a sign-in = %d, want the admin door", rec.Code)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	for _, f := range []string{"plus-jakarta-sans-2.071-latin.woff2", "bricolage-grotesque-1.001-latin.woff2"} {
		rec := c.get("/admin/fonts/"+f, nil)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "font/woff2" || !strings.HasPrefix(rec.Body.String(), "wOF2") {
			t.Errorf("%s = %d %q", f, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
	for _, bad := range []string{"OFL-PlusJakartaSans.txt", "missing.woff2", "..%2fpasskey.js"} {
		if rec := c.get("/admin/fonts/"+bad, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", bad, rec.Code)
		}
	}
	rec := c.get("/admin/", nil)
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "font-src 'self'") || !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "script-src https://auth.example.com/admin/search.js;") {
		t.Errorf("admin CSP = %q", csp)
	}
	if !strings.Contains(rec.Body.String(), `url(/admin/fonts/plus-jakarta-sans-2.071-latin.woff2)`) || strings.Contains(rec.Body.String(), "fonts.googleapis") {
		t.Error("the admin page does not load its fonts from this host")
	}
	// The public pages are unchanged: no fonts.
	if csp := anon.get("/login", nil).Header().Get("Content-Security-Policy"); strings.Contains(csp, "font-src") {
		t.Errorf("login CSP = %q", csp)
	}
}

func TestTileLettersAndInitials(t *testing.T) {
	for in, want := range map[string]string{
		"Reading insights": "Ri", "NoteBook": "Nb", "Planka": "Pl", "LAB-DB": "Ld", "X": "X", "": "?", "handbook": "Ha",
	} {
		if got := tileLetters(in); got != want {
			t.Errorf("tileLetters(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"jo.smith@example.com": "JS", "admin@example.com": "AD", "a@x": "A"} {
		if got := initials(in); got != want {
			t.Errorf("initials(%q) = %q, want %q", in, got, want)
		}
	}
	//lint:ignore SA4000 the test is that two calls give the same tile.
	if appTile("handbook", "Handbook") != appTile("handbook", "Handbook") {
		t.Error("an app's tile is not the same every time")
	}
}
