package server

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// staffOnlyListServer builds a server whose lists hold the roles of an RDH-like
// deployment: records_admin holds Records' Administrator role, prototypes
// holds Records' Administrator and Letters' User, planka-admins holds
// Planka's Administrator, and planka-users holds Planka's User only. bg_warehouse
// holds no role. The first three are staff only; planka-users and
// bg_warehouse are not. adjust is applied to the settings (nil for none).
func staffOnlyListServer(t *testing.T, adjust func(*config.Config)) (*Server, *captureSender) {
	t.Helper()
	srv, sender := testServerWith(t, adjust)
	ctx := context.Background()
	for _, g := range []string{"records_admin", "prototypes", "planka-admins", "planka-users", "bg_warehouse"} {
		if err := srv.store.CreateGroupOfKind(ctx, g, "", store.GroupKindList); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []store.RoleAssignment{
		{App: "records", Role: "admin", Kind: store.AssignList, Ref: "records_admin"},
		{App: "records", Role: "admin", Kind: store.AssignList, Ref: "prototypes"},
		{App: "letters", Role: "user", Kind: store.AssignList, Ref: "prototypes"},
		{App: "planka", Role: "admin", Kind: store.AssignList, Ref: "planka-admins"},
		{App: "planka", Role: "user", Kind: store.AssignList, Ref: "planka-users"},
	} {
		mustAssign(t, srv, a)
	}
	return srv, sender
}

// A list that holds any app role other than User is staff only; a list that
// holds only User, or nothing, is not.
func TestStaffOnlyListsFromRoles(t *testing.T) {
	srv, _ := staffOnlyListServer(t, nil)
	ctx := context.Background()
	got := srv.refusedTargets(ctx)
	for _, g := range []string{"records_admin", "prototypes", "planka-admins"} {
		if r, _ := got.reason(g); r != refusedAppRole {
			t.Errorf("%s: reason %q, want %q", g, r, refusedAppRole)
		}
	}
	for _, g := range []string{"planka-users", "bg_warehouse", "admin"} {
		if _, refused := got.reason(g); refused {
			t.Errorf("%s should not be a refused target (reserved roles have their own check)", g)
		}
	}
	staffOnly, loaded := srv.staffOnlyLists(ctx)
	if !loaded || staffOnly["planka-users"] || !staffOnly["planka-admins"] {
		t.Errorf("staffOnlyLists = %v, %v", staffOnly, loaded)
	}
}

// A list becomes staff only as soon as it is given a role other than User and opens
// again when the last such role is taken away, with no restart. A role for
// an app or role the manifest does not declare makes the list staff only too.
func TestListIsStaffOnlyWhileItHoldsSuchARole(t *testing.T) {
	srv, _ := staffOnlyListServer(t, nil)
	ctx := context.Background()
	isStaffOnly := func(g string) bool {
		staffOnly, _ := srv.staffOnlyLists(ctx)
		return staffOnly[g]
	}
	if isStaffOnly("planka-users") {
		t.Fatal("planka-users is staff only while it holds only User")
	}
	mustAssign(t, srv, store.RoleAssignment{App: "planka", Role: "owner", Kind: store.AssignList, Ref: "planka-users"})
	if !isStaffOnly("planka-users") {
		t.Error("planka-users is not staff only once it holds Board owner")
	}
	if err := removeRoleAssignment(ctx, srv.store, "planka", "owner", store.AssignList, "planka-users"); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	if isStaffOnly("planka-users") {
		t.Error("planka-users is still staff only once Board owner is taken away")
	}
	mustAssign(t, srv, store.RoleAssignment{App: "gone-app", Role: "editor", Kind: store.AssignList, Ref: "bg_warehouse"})
	if !isStaffOnly("bg_warehouse") {
		t.Error("a role the manifest does not declare does not close its list")
	}
}

// A stranger (an address the gateway does not count as staff, who can sign
// in only as a guest) cannot be made a member of a staff-only list, on the
// confirmation page or by a direct request; a member of staff can, and the
// stranger can still join a list that holds only User.
func TestGuestMembershipRefusedForAppRoleGroup(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := staffOnlyListServer(t, nil)
	ctx := context.Background()
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	tok := extractCSRF(t, c.get("/admin/groups/new", nil).Body.String())

	// Pasting a stranger and a colleague: the page lists the stranger as not
	// addable and offers only the colleague.
	rec := c.postForm("/admin/groups/records_admin/members", url.Values{"csrf": {tok}, "emails": {strangerAddr + "\nstaff@example.com"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("paste = %d, want the confirmation page", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"Cannot be added (1)", "To be added (1)", `value="staff@example.com"`, "staff only"} {
		if !strings.Contains(body, want) {
			t.Errorf("confirmation page missing %q", want)
		}
	}
	if strings.Contains(body, `value="`+strangerAddr+`"`) {
		t.Error("the stranger is offered for adding")
	}

	// A direct request naming the stranger adds nothing.
	rec = c.postForm("/admin/groups/records_admin/members/confirm", url.Values{"csrf": {tok}, "add": {strangerAddr}})
	if rec.Code != http.StatusFound {
		t.Fatalf("confirm = %d", rec.Code)
	}
	if m, _ := srv.store.ListGroupMembers(ctx, "records_admin"); len(m) != 0 {
		t.Fatalf("stranger added to records_admin: %v", m)
	}
	if page := c.get("/admin/groups", nil).Body.String(); !strings.Contains(page, adminWarnings["members-refused"]) {
		t.Error("the groups page does not say why nothing was added")
	}

	// A member of staff is added, with the stranger in the same request left out.
	rec = c.postForm("/admin/groups/records_admin/members/confirm", url.Values{"csrf": {tok}, "add": {strangerAddr, "staff@example.com"}})
	if rec.Code != http.StatusFound {
		t.Fatalf("confirm = %d", rec.Code)
	}
	if m, _ := srv.store.ListGroupMembers(ctx, "records_admin"); len(m) != 1 || m[0] != "staff@example.com" {
		t.Errorf("records_admin members = %v, want only the staff member", m)
	}

	// An ordinary group still takes the stranger.
	rec = c.postForm("/admin/groups/planka-users/members/confirm", url.Values{"csrf": {tok}, "add": {strangerAddr}})
	if rec.Code != http.StatusFound {
		t.Fatalf("confirm = %d", rec.Code)
	}
	if m, _ := srv.store.ListGroupMembers(ctx, "planka-users"); len(m) != 1 || m[0] != strangerAddr {
		t.Errorf("planka-users members = %v, want the stranger", m)
	}
}

// A feed-filled group takes no hand-added member at all, so neither a card
// nor a membership can sidestep the feed.
func TestFeedGroupTakesNoHandAddedMember(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := feedServer(t, "https://feed.example.com/list", "")
	ctx := context.Background()
	if err := srv.store.CreateGroup(ctx, "rdh-advisers", ""); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	tok := extractCSRF(t, c.get("/admin/groups/new", nil).Body.String())

	c.postForm("/admin/groups/rdh-advisers/members", url.Values{"csrf": {tok}, "emails": {strangerAddr}})
	c.postForm("/admin/groups/rdh-advisers/members/confirm", url.Values{"csrf": {tok}, "add": {strangerAddr}})
	if m, _ := srv.store.ListGroupMembers(ctx, "rdh-advisers"); len(m) != 0 {
		t.Errorf("hand-added member in a feed group: %v", m)
	}
}

// A stranger cannot reach a staff-only list through an include, nor keep one
// after a list they belong to became staff only: the list is dropped when their groups
// are worked out, so the app's guard refuses them. A member of staff in the
// same included group keeps the role.
func TestGuestCannotReachAppRoleThroughInclude(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := staffOnlyListServer(t, nil)
	openToGuestsForTest(t, srv, "apply")
	ctx := context.Background()
	if err := srv.store.CreateGroup(ctx, "collaborators", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.AddGroupMembers(ctx, "collaborators", []string{strangerAddr, "staff@example.com"}); err != nil {
		t.Fatal(err)
	}
	policy := groupGuard(t, srv, "records_admin")
	// Signed in before the include exists: the refusal at the guard re-reads
	// the groups, and the re-read must drop the role as well.
	early := newClient(t, srv.Handler())
	loginGuest(t, early, sender, strangerAddr)
	if err := srv.store.AddGroupInclude(ctx, "records_admin", "collaborators"); err != nil {
		t.Fatal(err)
	}
	if rec := early.get("/verify", policy); rec.Code == http.StatusOK {
		t.Error("a signed-in guest reached an application role once the include was added")
	}

	guest := newClient(t, srv.Handler())
	loginGuest(t, guest, sender, strangerAddr)
	if id := sessionOf(t, srv, guest); strings.Contains(","+id.Groups+",", ",records_admin,") {
		t.Errorf("guest session groups = %q, want no records_admin", id.Groups)
	}
	if rec := guest.get("/verify", policy); rec.Code == http.StatusOK {
		t.Error("a guest reached an application role through an include")
	}

	staff := newClient(t, srv.Handler())
	loginAs(t, staff, sender, "staff@example.com", nil)
	if rec := staff.get("/verify", policy); rec.Code != http.StatusOK {
		t.Errorf("staff through the same include = %d, want 200", rec.Code)
	}
}

// Including a group with outside members in a staff-only list, directly or
// through a group that the list includes, is refused and undone; an include
// of staff only goes ahead.
func TestIncludeBringingOutsidersIntoAppRoleRefused(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := staffOnlyListServer(t, nil)
	ctx := context.Background()
	for _, g := range []string{"middle", "collaborators", "staff"} {
		if err := srv.store.CreateGroup(ctx, g, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := srv.store.AddGroupMembers(ctx, "collaborators", []string{strangerAddr}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.AddGroupMembers(ctx, "staff", []string{"staff@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.AddGroupInclude(ctx, "records_admin", "middle"); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	tok := extractCSRF(t, c.get("/admin/groups/new", nil).Body.String())
	include := func(group, included string) string {
		c.postForm("/admin/groups/"+group+"/includes", url.Values{"csrf": {tok}, "included": {included}})
		ck := c.cookies[srv.noticeCookieName()]
		if ck == nil {
			return ""
		}
		return ck.Value
	}
	for _, g := range []string{"records_admin", "middle"} {
		if loc := include(g, "collaborators"); !strings.Contains(loc, "include-refused") {
			t.Fatalf("include of outsiders into %s: %q, want include-refused", g, loc)
		}
		members, _, _ := srv.store.GroupMembersResolved(ctx, "records_admin")
		for _, m := range members {
			if m == strangerAddr {
				t.Fatalf("the refused include into %s was kept", g)
			}
		}
	}
	if loc := include("records_admin", "staff"); !strings.Contains(loc, "include-added") {
		t.Fatalf("include of staff: %q, want include-added", loc)
	}
}

// A card label that could pass for an address or split a header list is
// refused; an ordinary label with punctuation is accepted.
func TestCardLabelRefusesAtCommaAndLineBreak(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardsAdmin(t)
	form := func(label string) url.Values {
		return url.Values{"csrf": {csrfOf(t, c, "/admin/break/new")}, "label": {label}, "app": {"notebook"},
			"page.notebook": {"/search"}, "design": {strconv.FormatInt(firstDesign(t, srv).ID, 10)}}
	}
	for _, label := range []string{"ops@example.com", "Ops, Desk", "Warehouse\nB", "Desk\xff40"} {
		rec := c.postForm("/admin/break", form(label))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), html.EscapeString(msgCardBadLocation)) {
			t.Errorf("label %q: %d, want 400 with the location message", label, rec.Code)
		}
	}
	if rec := c.postForm("/admin/break", form("Visitor's Ops/Desk (VOD)")); rec.Code != http.StatusFound {
		t.Fatalf("an ordinary label was refused: %d %s", rec.Code, rec.Body.String())
	}
}
