package server

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// peopleServer is a server where each way of holding a role is used once:
// staff at example.com (the harness's domain group), a domain group for
// partner.org on "dom", the list "team" on "lst", the staff-only list
// "seniors" and a person on "per", guests on "apply", the RDH network on
// "net", and "shut", which nothing opens. It returns the server, the mail
// sender, and an administrator's client.
func peopleServer(t *testing.T) (*Server, *captureSender, *client) {
	t.Helper()
	ranges, err := config.ParseNetworkRanges("RDH=10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	srv, sender := guestServerWith(t, func(c *config.Config) {
		c.NetworkRanges = ranges
		c.NetworkNames = config.NetworkNamesAsWritten("RDH=10.0.0.0/8")
	})
	ctx := context.Background()
	for _, app := range []string{"dom", "lst", "per", "net", "shut"} {
		testGuardApp(t, srv, app)
	}
	mustDomainGroup(t, srv, "partners", "partner.org")
	mustAssign(t, srv, store.RoleAssignment{App: "dom", Role: "user", Kind: store.AssignDomainGroup, Ref: "partners"})
	if err := srv.store.CreateGroupOfKind(ctx, "team", "Team", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.CreateGroupOfKind(ctx, "seniors", "Seniors", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.AddGroupMembers(ctx, "team", []string{"amy@example.com", "outsider@else.org"}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.AddGroupMembers(ctx, "seniors", []string{"amy@example.com", "outsider@else.org"}); err != nil {
		t.Fatal(err)
	}
	mustAssign(t, srv, store.RoleAssignment{App: "lst", Role: "user", Kind: store.AssignList, Ref: "team"})
	// An Administrator role makes seniors staff only.
	mustAssign(t, srv, store.RoleAssignment{App: "per", Role: "admin", Kind: store.AssignList, Ref: "seniors"})
	mustAssign(t, srv, store.RoleAssignment{App: "per", Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com", How: store.AssignedByAdmin, CreatedBy: "admin@example.com", Until: time.Now().Add(60 * 24 * time.Hour)})
	mustAssign(t, srv, store.RoleAssignment{App: "net", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	srv.markGroupsChanged(srv.now())
	srv.forgetRoles()
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	return srv, sender, c
}

// The person view's answer, app by app, is /verify's for a session at the
// address: away from the network, and on it, for staff (by the harness's
// domain group and by a second domain), a member on a list, a guest, and a
// person given a role directly.
func TestPersonViewMatchesVerify(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, _ := peopleServer(t)
	ctx := context.Background()
	for _, who := range []struct {
		addr  string
		guest bool
	}{
		{"amy@example.com", false},
		{"p@partner.org", false},
		{"outsider@else.org", false},
		{strangerAddr, true},
	} {
		c := newClient(t, srv.Handler())
		if who.guest {
			loginGuest(t, c, sender, who.addr)
		} else {
			loginAs(t, c, sender, who.addr, nil)
		}
		world, err := srv.loadRolesWorld(ctx)
		if err != nil {
			t.Fatal(err)
		}
		sub, _, _, err := srv.personSubject(ctx, who.addr)
		if err != nil {
			t.Fatal(err)
		}
		apps := srv.personReach(world, sub)
		if len(apps) != len(srv.appRoles.Apps) {
			t.Fatalf("%s: %d apps listed, want %d", who.addr, len(apps), len(srv.appRoles.Apps))
		}
		for _, pa := range apps {
			away, onNet := false, pa.Open
			for _, l := range pa.Lines {
				away = away || !l.Network
			}
			off := guardFor(pa.Name)
			off["X-Forwarded-For"] = "192.0.2.10"
			got := c.get("/verify", off).Code == http.StatusOK
			if got != away {
				t.Errorf("%s at %s: /verify admits %v, the person view says %v", who.addr, pa.Name, got, away)
			}
			h := guardFor(pa.Name)
			h["X-Forwarded-For"] = "10.1.2.3"
			if got := c.get("/verify", h).Code == http.StatusOK; got != onNet {
				t.Errorf("%s at %s on the network: /verify admits %v, the person view says %v", who.addr, pa.Name, got, onNet)
			}
		}
	}
}

// gridRow is one row of the person view's grid of roles, as its cells' text,
// and whether it carries an End form.
type gridRow struct {
	Cells []string
	End   bool
	Icon  string
}

var (
	gridRowRe  = regexp.MustCompile(`(?s)<div class="pv-grow">(.*?)\n    </div>`)
	gridCellRe = regexp.MustCompile(`(?s)<div[^>]*>(.*?)</div>`)
	tagRe      = regexp.MustCompile(`(?s)<[^>]*>`)
	iconRe     = regexp.MustCompile(`<use href="#([a-z-]+)"`)
)

// personGrid reads the rows of the grid of roles from a person view.
func personGrid(page string) []gridRow {
	var out []gridRow
	for _, m := range gridRowRe.FindAllStringSubmatch(page, -1) {
		r := gridRow{End: strings.Contains(m[1], `name="take"`)}
		if ic := iconRe.FindStringSubmatch(m[1]); ic != nil {
			r.Icon = ic[1]
		}
		for _, c := range gridCellRe.FindAllStringSubmatch(m[1], -1) {
			r.Cells = append(r.Cells, strings.TrimSpace(html.UnescapeString(tagRe.ReplaceAllString(c[1], ""))))
		}
		out = append(out, r)
	}
	return out
}

// gridFind is the row of an app and a source phrase.
func gridFind(t *testing.T, rows []gridRow, app, source string) gridRow {
	t.Helper()
	for _, r := range rows {
		if len(r.Cells) >= 5 && strings.HasSuffix(r.Cells[0], app) && strings.Contains(r.Cells[2], source) {
			return r
		}
	}
	t.Fatalf("no row for %s held through %q in %+v", app, source, rows)
	return gridRow{}
}

// The person view has one row in the grid for each way a role is held, with
// the approved phrase and icon for its source, and says what is not open.
func TestPersonViewGridHasARowForEachSource(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, _, c := peopleServer(t)
	page := html.UnescapeString(c.get("/admin/people?email=AMY%40Example.com", nil).Body.String())
	for _, want := range []string{"<h1>amy@example.com</h1>", ">Staff<", `<a href="/admin/groups/` + staffHarnessGroup + `">example.com</a>`,
		"Staff, through the trusted organisation example.com", "Credentialed as", "Grant a role",
		"Only the last 30 days, the latest 200 sign-in records and the latest 250 admin actions are searched."} {
		if !strings.Contains(page, want) {
			t.Errorf("amy's view lacks %q", want)
		}
	}
	rows := personGrid(page)
	for _, w := range []struct{ app, source, icon string }{
		{"harness", "Everyone at example.com", "k-domain"},
		{"lst", "The Team group", "k-list"},
		{"per", "A grant to amy", "k-person"},
		{"net", "The RDH network", "k-net"},
	} {
		if r := gridFind(t, rows, w.app, w.source); r.Icon != w.icon {
			t.Errorf("%s through %q has icon %q, want %q", w.app, w.source, r.Icon, w.icon)
		}
	}
	// Two roles in one app, from two sources, are two rows.
	n := 0
	for _, r := range rows {
		if strings.HasSuffix(r.Cells[0], "per") {
			n++
		}
	}
	if n < 2 {
		t.Errorf("per has %d rows, want one for each of its two sources: %+v", n, rows)
	}
	m := regexp.MustCompile(`amy holds roles in (\d+) of 7 apps`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no heading")
	}
	if want := strconv.Itoa(distinctApps(rows)); m[1] != want {
		t.Errorf("the heading counts %s apps, the grid has %s", m[1], want)
	}
	if !strings.Contains(page, "shut are not open to amy.") && !strings.Contains(page, "shut is not open to amy.") && !strings.Contains(page, " and shut are not open to amy.") {
		t.Errorf("no line naming shut as not open: %s", regexp.MustCompile(`[^>]*not open to[^<]*`).FindString(page))
	}
	// A guest sees the guests' source.
	page = html.UnescapeString(c.get("/admin/people?email=nobody%40else.org", nil).Body.String())
	rows = personGrid(page)
	if r := gridFind(t, rows, "apply", msgWhyGuests); r.Icon != "k-guest" {
		t.Errorf("the guests' source has icon %q", r.Icon)
	}
	for _, want := range []string{">Guest<", "Guest</dd>", "This person is not on any list.", "This person is not signed in anywhere."} {
		if !strings.Contains(page, want) {
			t.Errorf("the guest's view lacks %q", want)
		}
	}
	page = html.UnescapeString(c.get("/admin/people?email=outsider%40else.org", nil).Body.String())
	for _, want := range []string{">Member<", ">Staff only<", "Seniors</a>, kept by hand", "Team</a>, kept by hand"} {
		if !strings.Contains(page, want) {
			t.Errorf("the outsider's view lacks %q", want)
		}
	}
	// An address that is not a whole one is answered, escaped, on the
	// search; nothing is looked up.
	page = c.get("/admin/people?email=%3Cb%3Ex", nil).Body.String()
	if !strings.Contains(page, "&lt;b&gt;x is not a full email address.") || strings.Contains(page, "<b>x") {
		t.Error("a part address is not refused, or not escaped")
	}
}

// The index has the search, the people seen lately and the People sub-tabs.
func TestPeopleIndex(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := peopleServer(t)
	p := newClient(t, srv.Handler())
	loginAs(t, p, sender, "amy@example.com", nil)
	p.get("/verify", guardFor("lst"))
	time.Sleep(50 * time.Millisecond)
	page := html.UnescapeString(c.get("/admin/people", nil).Body.String())
	for _, want := range []string{`<form class="pv-find" method="get" action="/admin/people" role="search">`, msgPeopleRecentHead,
		`href="/admin/people?email=amy%40example.com">amy@example.com</a>`, `href="/admin/invitations"`, `href="/admin/sessions"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the People page lacks %q", want)
		}
	}
}

var formRe = regexp.MustCompile(`(?s)<form method="post" action="([^"]+)">(.*?)</form>`)

// Every form on the person view posts, with the CSRF token, to a handler the
// other admin pages use, and each returns to the person.
func TestPersonActionsUseTheExistingHandlers(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := peopleServer(t)
	ctx := context.Background()
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	amy2 := newClient(t, srv.Handler())
	loginAs(t, amy2, sender, "amy@example.com", nil)
	if err := srv.store.CreateGroupOfKind(ctx, "extra", "Extra", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()

	page := c.get("/admin/people?email=amy%40example.com", nil).Body.String()
	allowed := regexp.MustCompile(`^/admin/(apps/[a-z]+/review|groups/[a-z-]+/members|sessions/end|sessions/end-one)$`)
	forms := formRe.FindAllStringSubmatch(page, -1)
	if len(forms) < 4 {
		t.Fatalf("only %d forms on the person view", len(forms))
	}
	csrf := extractCSRF(t, page)
	for _, f := range forms {
		if !allowed.MatchString(f[1]) {
			t.Errorf("a form posts to %s", f[1])
		}
		if !strings.Contains(f[2], `name="csrf" value="`+csrf+`"`) {
			t.Errorf("the form to %s carries no CSRF token", f[1])
		}
	}

	// Without the token, nothing happens.
	if rec := c.postForm("/admin/groups/extra/members", url.Values{"email": {"amy@example.com"}, "back": {"person"}}); rec.Code != http.StatusForbidden {
		t.Errorf("adding without a token = %d", rec.Code)
	}
	// Remove a direct assignment: the app's review, as on the app's page.
	rec := c.postForm("/admin/apps/per/review", url.Values{"csrf": {csrf}, "take": {"user|person|amy@example.com"}})
	if body := html.UnescapeString(rec.Body.String()); rec.Code != http.StatusOK || !strings.Contains(body, "Review the changes") || !strings.Contains(body, "Take from") {
		t.Errorf("remove = %d, not the review", rec.Code)
	}
	// Add to a list returns to the person.
	rec = c.postForm("/admin/groups/extra/members", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}, "back": {"person"}})
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound || loc != "/admin/people?email=amy%40example.com" {
		t.Errorf("add to a list = %d %s", rec.Code, loc)
	}
	if ms, _ := srv.store.ListGroupMembers(ctx, "extra"); len(ms) != 1 || ms[0] != "amy@example.com" {
		t.Errorf("extra = %v", ms)
	}
	if body := html.UnescapeString(c.get("/admin/people?email=amy%40example.com", nil).Body.String()); !strings.Contains(body, adminNotices["member-added"]) || !strings.Contains(body, ">Extra<") {
		t.Error("the person view does not confirm the list or show it")
	}
	// Sign out one session, then everywhere.
	sess := srv.liveSessionsNow("amy@example.com", srv.now())
	if len(sess) != 2 {
		t.Fatalf("amy has %d sessions", len(sess))
	}
	rec = c.postForm("/admin/sessions/end-one", url.Values{"csrf": {csrf}, "id": {strconv.FormatInt(sess[0].ID, 10)}, "email": {"amy@example.com"}, "back": {"person"}})
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound || loc != "/admin/people?email=amy%40example.com" {
		t.Errorf("sign out one = %d %s", rec.Code, loc)
	}
	rec = c.postForm("/admin/sessions/end", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}, "back": {"person"}})
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound || loc != "/admin/people?email=amy%40example.com" {
		t.Errorf("sign out everywhere = %d %s", rec.Code, loc)
	}
	if n := len(srv.liveSessionsNow("amy@example.com", srv.now())); n != 0 {
		t.Errorf("amy still has %d sessions", n)
	}
	// back=person with anything but a whole address returns where it
	// always did.
	rec = c.postForm("/admin/sessions/end", url.Values{"csrf": {csrf}, "email": {"https://evil.example/"}, "back": {"person"}})
	if loc := rec.Header().Get("Location"); strings.Contains(loc, "evil") || strings.HasPrefix(loc, "/admin/people") {
		t.Errorf("a bad address went to %s", loc)
	}
}

// The Apps page's old address check opens the person.
func TestAppsCheckRedirectsToPeople(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, _, c := peopleServer(t)
	for _, q := range []string{"check", "address"} {
		rec := c.get("/admin/apps?"+q+"=amy%40example.com", nil)
		if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound || loc != "/admin/people?email=amy%40example.com" {
			t.Errorf("?%s= = %d %s", q, rec.Code, loc)
		}
	}
	// Give access opens the app's picker with the address in it.
	page := c.get("/admin/apps/shut?person=amy%40example.com", nil).Body.String()
	if !strings.Contains(page, `name="pa.user" value="amy@example.com"`) {
		t.Error("the picker is not given the address")
	}
	if page := c.get("/admin/apps/shut?person=%22%3E%3Cx", nil).Body.String(); strings.Contains(page, `"><x`) {
		t.Error("a bad address reached the picker")
	}
}

// The addresses on the main admin pages link to the person.
func TestAddressesLinkToThePerson(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := peopleServer(t)
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	amy.get("/verify", guardFor("lst"))
	c.postForm("/admin/groups/team/members", url.Values{"csrf": {csrfOf(t, c, "/admin/groups/team")}, "email": {"bob@example.com"}})
	openInvitationTo(t, srv, "amy@example.com")
	time.Sleep(50 * time.Millisecond)
	link := `href="/admin/people?email=amy%40example.com">amy@example.com</a>`
	for _, p := range []string{"/admin/groups/team", "/admin/sessions", "/admin/access", "/admin/apps/per", "/admin/invitations"} {
		if !strings.Contains(c.get(p, nil).Body.String(), link) {
			t.Errorf("%s does not link amy to the person view", p)
		}
	}
	if !strings.Contains(c.get("/admin/audit", nil).Body.String(), `href="/admin/people?email=bob%40example.com"`) {
		t.Error("the admin audit does not link the member added")
	}
	// The audit, filtered to bob, lists the member added and not the
	// administrator's other actions.
	body := html.UnescapeString(c.get("/admin/audit?email=bob%40example.com", nil).Body.String())
	if !strings.Contains(body, "Only the actions about bob@example.com, or taken by them, are listed.") || !strings.Contains(body, "Member added") ||
		!strings.Contains(body, "Only the latest 250 admin actions are searched.") {
		t.Error("the audit is not filtered to bob")
	}
}

// openInvitationTo stores an open invitation to per for addr.
func openInvitationTo(t *testing.T, srv *Server, addr string) {
	t.Helper()
	sent := time.Now()
	if _, err := srv.store.CreateInvitations(context.Background(), []store.Invitation{{
		Email: addr, App: "per", Role: "admin", TokenHash: "h-" + addr, CreatedBy: "admin@example.com",
		CreatedAt: sent, SentAt: sent, ExpiresAt: sent.Add(inviteTTL),
	}}, nil); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
}

// Only an administrator sees the People page.
func TestPeopleIsAdminOnly(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, _ := peopleServer(t)
	anon := newClient(t, srv.Handler())
	if rec := anon.get("/admin/people?email=amy%40example.com", nil); rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login") {
		t.Errorf("signed out = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	staff := newClient(t, srv.Handler())
	loginAs(t, staff, sender, "amy@example.com", nil)
	rec := staff.get("/admin/people?email=amy%40example.com", nil)
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/denied") {
		t.Errorf("staff = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if strings.Contains(rec.Body.String(), "can open") {
		t.Error("the page was shown to staff")
	}
}

// The invitations to an address are listed on the person.
func TestPersonInvitations(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := peopleServer(t)
	openInvitationTo(t, srv, "new@else.org")
	page := html.UnescapeString(c.get("/admin/people?email=new%40else.org", nil).Body.String())
	for _, want := range []string{"per: Administrator", inviteWaiting, "/admin/invitations#inv-"} {
		if !strings.Contains(page, want) {
			t.Errorf("the person view lacks %q", want)
		}
	}
}

// back=person returns to the person only with a whole address: anything
// else returns where the handler always did.
func TestPersonBackNeedsAWholeAddress(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, _, c := peopleServer(t)
	csrf := csrfOf(t, c, "/admin/people?email=amy%40example.com")
	rec := c.postForm("/admin/sessions/end-one", url.Values{"csrf": {csrf}, "id": {"0"}, "email": {"https://evil.example/"}, "back": {"person"}})
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound || loc != "/admin/sessions" {
		t.Errorf("sign out one with a bad address = %d %s, want /admin/sessions", rec.Code, loc)
	}
}

// A network assignment of a role other than User, stored before the store
// refused one, gives nothing, so the person view shows no line for it.
func TestPersonViewIgnoresALegacyNetworkRole(t *testing.T) {
	srv, _, _ := peopleServer(t)
	ctx := context.Background()
	w, err := srv.loadRolesWorld(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w.as = append(w.as, store.RoleAssignment{App: "shut", Role: "admin", Kind: store.AssignNetwork, Ref: "rdh"})
	sub, _, _, err := srv.personSubject(ctx, "amy@example.com")
	if err != nil {
		t.Fatal(err)
	}
	apps := srv.personReach(w, sub)
	for _, pa := range apps {
		if pa.Name == "shut" && (pa.Open || len(pa.Lines) > 0) {
			t.Errorf("shut is open through a legacy network role: %+v", pa)
		}
	}
}

func distinctApps(rows []gridRow) int {
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.Cells[0]] = true
	}
	return len(seen)
}
