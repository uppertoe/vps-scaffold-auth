package server

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// roleTakeEvents are the admin-log records of role removals, by target.
func roleTakeEvents(t *testing.T, srv *Server) map[string][]store.AdminEvent {
	t.Helper()
	events, err := srv.store.ListAdminEvents(context.Background(), 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]store.AdminEvent{}
	for _, e := range events {
		if e.Action == store.AdminActionRoleTake {
			out[e.Target] = append(out[e.Target], e)
		}
	}
	return out
}

// A person, a list and a domain group given a role the snippet no longer
// declares are listed apart on the app's page, each with its own Remove, and
// removing them goes through the review and is recorded like any removal.
func TestLeftoverRolesShownAndRemovable(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := appsAdmin(t)
	ctx := context.Background()
	mustDomainGroup(t, srv, "staff", "example.com")
	if err := srv.store.CreateGroupOfKind(ctx, "exec", "Department executive", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: "kept@example.org", How: store.AssignedByAdmin, CreatedBy: "admin@example.com"})
	leftovers := []store.RoleAssignment{
		{App: "enquiries", Role: "editor", Kind: store.AssignPerson, Ref: "daniel@example.org", How: store.AssignedByAdmin, CreatedBy: "admin@example.com"},
		{App: "enquiries", Role: "editor", Kind: store.AssignList, Ref: "exec"},
		{App: "enquiries", Role: "editor", Kind: store.AssignDomainGroup, Ref: "staff"},
	}
	for _, a := range leftovers {
		mustAssign(t, srv, a)
	}
	if !srv.roleData(ctx).staffOnly["exec"] {
		t.Fatal("a leftover role other than User does not make the list staff only")
	}

	body := html.UnescapeString(c.get("/admin/apps/enquiries", nil).Body.String())
	for _, want := range []string{
		msgLeftoverHeading, msgLeftoverNote + " " + msgLeftoverStaffOnly,
		`name="take" value="editor|person|daniel@example.org"`,
		`name="take" value="editor|list|exec"`,
		`name="take" value="editor|domain_group|staff"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("app page lacks %q", want)
		}
	}
	// The leftover person is not among the people given a declared role.
	people := body[strings.Index(body, `id="people"`):strings.Index(body, `id="leftovers"`)]
	if strings.Contains(people, "daniel@example.org") {
		t.Error("the leftover person is listed among the people given a declared role")
	}
	// The Apps page and the Overview both point to it.
	if b := html.UnescapeString(c.get("/admin/apps", nil).Body.String()); !strings.Contains(b, `<a href="/admin/apps/enquiries">Fellowship enquiries</a>`+msgLeftoverLine) {
		t.Error("/admin/apps lacks the leftover line")
	}
	home := html.UnescapeString(c.get("/admin/", nil).Body.String())
	if row := homeRow(t, home, fmt.Sprintf(msgWaitLeftoverTitle, "Fellowship enquiries")); !strings.Contains(row, `href="/admin/apps/enquiries">Open the app</a>`) {
		t.Error("Home lacks the leftover row and its Open the app")
	}

	var vals []string
	for _, take := range []string{"editor|person|daniel@example.org", "editor|list|exec", "editor|domain_group|staff"} {
		page := reviewOf(t, c, "enquiries", url.Values{"take": {take}})
		got := changeValues(page)
		if len(got) != 1 || got[0] != "take|"+take+"|0" {
			t.Fatalf("review of %q = %q", take, got)
		}
		vals = append(vals, got...)
	}
	rec := c.postForm("/admin/apps/enquiries/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/enquiries")}, "c": vals})
	if rec.Code != http.StatusFound {
		t.Fatalf("save = %d", rec.Code)
	}
	as, _ := srv.store.ListRoleAssignments(ctx, "enquiries")
	if len(as) != 2 {
		t.Errorf("assignments after removal = %+v, want only the two declared ones", as)
	}
	for _, a := range as {
		if a.Role == "editor" {
			t.Errorf("leftover kept: %+v", a)
		}
	}
	events := roleTakeEvents(t, srv)["enquiries:editor"]
	if len(events) != 3 {
		t.Fatalf("removal records = %+v, want three", events)
	}
	for _, e := range events {
		if e.Actor != "admin@example.com" {
			t.Errorf("event = %+v", e)
		}
	}
	if srv.roleData(ctx).staffOnly["exec"] {
		t.Error("the list is still staff only once its leftover is removed")
	}
	body = html.UnescapeString(c.get("/admin/apps/enquiries", nil).Body.String())
	if strings.Contains(body, msgLeftoverHeading) {
		t.Error("the leftover section is still shown with nothing in it")
	}
	if b := html.UnescapeString(c.get("/admin/apps", nil).Body.String()); strings.Contains(b, msgLeftoverLine) {
		t.Error("the leftover line is still shown once the leftovers are removed")
	}
}

// The Remove of a leftover takes only the assignment it names: a take value
// that names no assignment of this app is dropped, and one for another app's
// assignment is not reached from this app's page.
func TestLeftoverRemoveTakesOnlyWhatItNames(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := appsAdmin(t)
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "editor", Kind: store.AssignPerson, Ref: "daniel@example.org", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "editor", Kind: store.AssignPerson, Ref: "daniel@example.org", How: store.AssignedByAdmin})
	form := url.Values{"take": {"editor|person|nobody@example.org"}, "csrf": {csrfOf(t, c, "/admin/apps/enquiries")}}
	rec := c.postForm("/admin/apps/enquiries/review", form)
	if got := changeValues(rec.Body.String()); len(got) != 0 {
		t.Errorf("a take naming no assignment = %q", got)
	}
	page := reviewOf(t, c, "enquiries", url.Values{"take": {"editor|person|daniel@example.org"}})
	vals := changeValues(page)
	if rec := c.postForm("/admin/apps/enquiries/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/enquiries")}, "c": vals}); rec.Code != http.StatusFound {
		t.Fatalf("save = %d", rec.Code)
	}
	if as, _ := srv.store.ListRoleAssignments(context.Background(), "caffeine"); len(as) != 1 {
		t.Errorf("caffeine's assignment was taken from the enquiries page: %+v", as)
	}
}

// An app no snippet declares any longer keeps its assignments in the store.
// The Apps page and the Overview link to its page, which lists them for
// removal and gives nothing; once they are gone, the page is gone too.
func TestRemovedAppLeftoversCanBeFoundAndRemoved(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := appsAdmin(t)
	ctx := context.Background()
	mustAssign(t, srv, store.RoleAssignment{App: "cms", Role: "editor", Kind: store.AssignPerson, Ref: "daniel@example.org", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "cms", Role: "user", Kind: store.AssignGuests})
	line := msgRemovedAppBefore + `<a href="/admin/apps/cms">cms</a>` + msgRemovedAppAfter
	if b := html.UnescapeString(c.get("/admin/apps", nil).Body.String()); !strings.Contains(b, line) {
		t.Error("/admin/apps lacks the removed app's line")
	}
	home := html.UnescapeString(c.get("/admin/", nil).Body.String())
	if row := homeRow(t, home, fmt.Sprintf(msgWaitRemovedTitle, "cms")); !strings.Contains(row, `href="/admin/apps/cms">Open the app</a>`) {
		t.Error("Home lacks the removed app's row and its Open the app")
	}
	rec := c.get("/admin/apps/cms", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("removed app's page = %d", rec.Code)
	}
	body := html.UnescapeString(rec.Body.String())
	for _, want := range []string{
		msgRemovedAppNote, msgLeftoverHeading,
		`name="take" value="editor|person|daniel@example.org"`,
		`name="take" value="user|guests|"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("removed app's page lacks %q", want)
		}
	}
	for _, unwanted := range []string{"Give this role", "People given a role directly", `id="roles-form"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("removed app's page offers %q", unwanted)
		}
	}

	// Nothing can be given on it, even by a hand-made save.
	tok := csrfOf(t, c, "/admin/apps/cms")
	c.postForm("/admin/apps/cms/save", url.Values{"csrf": {tok}, "c": {"give|editor|person|new@example.org|0", "give|user|guests||0"}})
	if as, _ := srv.store.ListRoleAssignments(ctx, "cms"); len(as) != 2 {
		t.Errorf("assignments after a give on a removed app = %+v", as)
	}

	var vals []string
	for _, take := range []string{"editor|person|daniel@example.org", "user|guests|"} {
		vals = append(vals, changeValues(reviewOf(t, c, "cms", url.Values{"take": {take}}))...)
	}
	if rec := c.postForm("/admin/apps/cms/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/cms")}, "c": vals}); rec.Code != http.StatusFound {
		t.Fatalf("save = %d", rec.Code)
	}
	if as, _ := srv.store.ListRoleAssignments(ctx, "cms"); len(as) != 0 {
		t.Errorf("assignments after removal = %+v", as)
	}
	ev := roleTakeEvents(t, srv)
	if len(ev["cms:editor"]) != 1 || len(ev["cms:user"]) != 1 {
		t.Errorf("removal records = %+v", ev)
	}
	if rec := c.get("/admin/apps/cms", nil); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/apps" {
		t.Errorf("removed app with nothing left = %d to %q, want the overview", rec.Code, rec.Header().Get("Location"))
	}
	if rec := c.get("/admin/apps/never-declared", nil); rec.Code != http.StatusFound {
		t.Errorf("unknown app = %d, want a redirect", rec.Code)
	}
}

// The removed app's page and its Remove are admin pages like any other: a
// post without the form token does nothing, and a person who is not an
// administrator is sent to the no-access page.
func TestRemovedAppPageIsAdminOnly(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := appsAdmin(t)
	mustAssign(t, srv, store.RoleAssignment{App: "cms", Role: "editor", Kind: store.AssignPerson, Ref: "daniel@example.org", How: store.AssignedByAdmin})
	for _, path := range []string{"/admin/apps/cms/review", "/admin/apps/cms/save"} {
		rec := c.postForm(path, url.Values{"take": {"editor|person|daniel@example.org"}, "c": {"take|editor|person|daniel@example.org|0"}})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s without the form token = %d", path, rec.Code)
		}
	}
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	user := newClient(t, srv.Handler())
	loginAs(t, user, sender, "user@example.com", nil)
	for _, path := range []string{"/admin/apps/cms"} {
		rec := user.get(path, nil)
		if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/denied?rd=") {
			t.Errorf("non-admin on %s = %d to %q", path, rec.Code, rec.Header().Get("Location"))
		}
	}
	rec := user.postForm("/admin/apps/cms/save", url.Values{"c": {"take|editor|person|daniel@example.org|0"}})
	if rec.Code == http.StatusOK || rec.Code == http.StatusSeeOther {
		t.Errorf("non-admin save = %d", rec.Code)
	}
	if as, _ := srv.store.ListRoleAssignments(context.Background(), "cms"); len(as) != 1 {
		t.Errorf("a non-admin removed the assignment: %+v", as)
	}
}

// A role the manifest no longer declares neither admits a request, even to
// the User role that any role admits, nor is sent to the app in
// Remote-Roles. It still makes a list staff only.
func TestUndeclaredRoleNeitherAdmitsNorIsSent(t *testing.T) {
	srv, sender := rolesServer(t, "")
	ctx := context.Background()
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "editor", Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)

	wantDenied(t, "user role by a leftover role alone", c.get("/verify", roleGuard("caffeine", "")))

	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "admin", Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	rec := c.get("/verify", roleGuard("caffeine", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("user role by a declared role = %d", rec.Code)
	}
	if got := rec.Header().Get("Remote-Roles"); got != "admin" {
		t.Errorf("Remote-Roles = %q, want admin without the leftover", got)
	}

	if err := srv.store.CreateGroupOfKind(ctx, "exec", "", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	mustAssign(t, srv, store.RoleAssignment{App: "gone", Role: "editor", Kind: store.AssignList, Ref: "exec"})
	if !srv.roleData(ctx).staffOnly["exec"] {
		t.Error("a leftover for a removed app does not keep the list staff only")
	}
}
