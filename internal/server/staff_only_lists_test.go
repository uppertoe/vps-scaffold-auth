package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The lists RDH and MDH made staff only in November 2026, with the roles each
// holds. byRoles are the lists the role rule makes staff only: every RDH list,
// and on MDH every list but planka-users, which holds only User.
var serverLists = []struct {
	server  string
	holds   []store.RoleAssignment
	byRoles []string
}{
	{
		server: "RDH",
		holds: []store.RoleAssignment{
			{App: "records", Role: "admin", Ref: "records_admin"},
			{App: "records", Role: "admin", Ref: "prototypes"},
			{App: "letters", Role: "user", Ref: "prototypes"},
			{App: "enquiries", Role: "admin", Ref: "fellowship_admin"},
			{App: "planka", Role: "admin", Ref: "planka-admins"},
			{App: "roster", Role: "admin", Ref: "insights-admins"},
		},
		byRoles: []string{"fellowship_admin", "insights-admins", "planka-admins", "prototypes", "records_admin"},
	},
	{
		server: "MDH",
		holds: []store.RoleAssignment{
			{App: "planka", Role: "admin", Ref: "planka-admins"},
			{App: "planka", Role: "owner", Ref: "planka-owners"},
			{App: "planka", Role: "user", Ref: "planka-users"},
			{App: "cms", Role: "editor", Ref: "cms-editors"},
		},
		byRoles: []string{"cms-editors", "planka-admins", "planka-owners"},
	},
}

// The role rule makes exactly the lists in byRoles staff only on each server,
// and each is refused for an outsider as staff only.
func TestStaffOnlyListsOnBothServerShapes(t *testing.T) {
	for _, sl := range serverLists {
		t.Run(sl.server, func(t *testing.T) {
			ctx := context.Background()
			srv, _ := testServer(t)
			for _, a := range sl.holds {
				if err := srv.store.CreateGroupOfKind(ctx, a.Ref, "", store.GroupKindList); err != nil {
					t.Fatal(err)
				}
				a.Kind = store.AssignList
				mustAssign(t, srv, a)
			}
			staffOnly, loaded := srv.staffOnlyLists(ctx)
			if !loaded {
				t.Fatal("the role data was not read")
			}
			var got []string
			for g := range staffOnly {
				got = append(got, g)
				if reason, _ := srv.targetRefusal(ctx, g); reason != refusedAppRole {
					t.Errorf("%s is not refused as staff only: reason %q", g, reason)
				}
			}
			sort.Strings(got)
			if !reflect.DeepEqual(got, sl.byRoles) {
				t.Errorf("the role rule makes %v staff only, want %v", got, sl.byRoles)
			}
		})
	}
}

// A retired setting still set is named in a warning at start, and nothing is
// logged without one.
func TestRetiredSettingsWarnAtStart(t *testing.T) {
	srv, _ := testServerWith(t, func(c *config.Config) { c.RetiredSet = []string{"BREAKGLASS_REFUSED_GROUPS"} })
	var lines []string
	logf := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	srv.logRetiredSettings(logf)
	if len(lines) != 1 || !strings.Contains(lines[0], "WARNING: BREAKGLASS_REFUSED_GROUPS is no longer read") {
		t.Errorf("start log = %q", lines)
	}
	none, _ := testServer(t)
	lines = nil
	none.logRetiredSettings(logf)
	if len(lines) != 0 {
		t.Errorf("a server without a retired setting logs %q", lines)
	}
}

// An outsider on a staff-only list is never counted as its member: not in a
// session, whether a guest's, a member's or a card's, and not by the members
// endpoint. A member of staff on the same list is counted. The Groups page
// marks the outsider as not staff.
func TestOutsiderIsNeverAMemberOfAStaffOnlyList(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := staffOnlyListServer(t, func(c *config.Config) {
		c.MemberReaders = []config.MemberReader{{App: "digest", Token: digestToken, Groups: []string{"planka-admins", "planka-users"}}}
	})
	openToGuestsForTest(t, srv, "apply")
	srv.members = newMembersAPI(srv.cfg.MemberReaders)
	ctx := context.Background()
	for _, g := range []string{"planka-admins", "planka-users"} {
		// The store takes an outsider directly; the admin pages refuse one.
		if _, err := srv.store.AddGroupMembers(ctx, g, []string{strangerAddr, "staff@example.com"}); err != nil {
			t.Fatal(err)
		}
	}
	approveReaders(t, srv)
	for _, tier := range []string{authz.RoleGuest, authz.RoleMember} {
		if got := srv.computeGroups(ctx, strangerAddr, tier); got != tier+",planka-users" {
			t.Errorf("an outsider's groups on the %s tier = %q, want %s,planka-users", tier, got, tier)
		}
	}
	if got := srv.computeGroups(ctx, "staff@example.com", authz.RoleUser); got != "user,planka-admins,planka-users" {
		t.Errorf("staff groups = %q", got)
	}
	// The outsider holds Planka's User role through planka-users, so signs
	// in as a member, and never holds Administrator through planka-admins.
	c := newClient(t, srv.Handler())
	loginGuest(t, c, sender, strangerAddr)
	if id := sessionOf(t, srv, c); strings.Contains(","+id.Groups+",", ",planka-admins,") {
		t.Errorf("the outsider's session carries planka-admins: %q", id.Groups)
	}
	testGuardApp(t, srv, "planka")
	if rec := c.get("/verify", roleGuard("planka", "admin")); rec.Code == http.StatusOK {
		t.Error("the outsider holds Planka's Administrator role")
	}
	if rec := membersGet(srv.MembersHandler(), "/v1/groups/planka-admins/members", digestToken, nil); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), strangerAddr) || !strings.Contains(rec.Body.String(), "staff@example.com") {
		t.Errorf("members of planka-admins = %d %s, want staff only", rec.Code, rec.Body)
	}
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	body := admin.get("/admin/groups/planka-admins", nil).Body.String()
	i := strings.Index(body, ">"+strangerAddr+"</a>")
	if i < 0 || !strings.Contains(body[i:i+400], "not staff") {
		t.Error("the Groups page does not mark the outsider as not staff")
	}
}

// A member who stays signed in loses a list at the next request once the
// list becomes staff only, and keeps the roles held another way.
func TestMemberLosesAListAtTheNextRequestOnceItIsStaffOnly(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := staffOnlyListServer(t, nil)
	openToGuestsForTest(t, srv, "apply")
	ctx := context.Background()
	if _, err := srv.store.AddGroupMembers(ctx, "planka-users", []string{strangerAddr}); err != nil {
		t.Fatal(err)
	}
	testGuardApp(t, srv, "planka")
	testGuardApp(t, srv, "caffeine")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignPerson, Ref: strangerAddr, How: store.AssignedByAdmin})
	c := newClient(t, srv.Handler())
	loginGuest(t, c, sender, strangerAddr)
	if rec := c.get("/verify", roleGuard("planka", "")); rec.Code != http.StatusOK {
		t.Fatalf("member on planka-users = %d, want 200", rec.Code)
	}
	mustAssign(t, srv, store.RoleAssignment{App: "planka", Role: "owner", Kind: store.AssignList, Ref: "planka-users"})
	if rec := c.get("/verify", roleGuard("planka", "")); rec.Code == http.StatusOK {
		t.Error("the member still reaches Planka through planka-users once it is staff only")
	}
	if rec := c.get("/verify", roleGuard("caffeine", "")); rec.Code != http.StatusOK {
		t.Errorf("the member's role held another way = %d %q, want 200", rec.Code, rec.Header().Get("Location"))
	}
}

// An outsider whose only role comes through a staff-only list holds no role: the
// sign-in sends no code and shows the same page as for any address that may
// not sign in, rather than signing the person in and ending the session at
// once. An outsider on a list that holds only User still signs in as a member.
func TestOutsiderWithOnlyAStaffOnlyListIsSentNoCode(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := staffOnlyListServer(t, nil)
	ctx := context.Background()
	const staffOnlyMember, anyAddressMember = "contractor@partner.org", "visitor@partner.org"
	if _, err := srv.store.AddGroupMembers(ctx, "planka-admins", []string{staffOnlyMember, anyAddressMember}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.AddGroupMembers(ctx, "planka-users", []string{anyAddressMember}); err != nil {
		t.Fatal(err)
	}
	testGuardApp(t, srv, "planka")
	if got := srv.loginRole(ctx, staffOnlyMember, false); got != authz.RoleDeny {
		t.Errorf("loginRole(%s) = %q, want no role", staffOnlyMember, got)
	}
	if got := srv.loginRole(ctx, anyAddressMember, false); got != authz.RoleMember {
		t.Errorf("loginRole(%s) = %q, want a member", anyAddressMember, got)
	}
	// A session that still carries the staff-only list gives no reason to stay.
	if srv.mayHoldRoleSnapshot(ctx, &session.Identity{Email: staffOnlyMember, Groups: "guest,planka-admins", Kind: session.KindMember}) {
		t.Error("a staff-only list in a member's session counts as a reason to sign in")
	}
	sender.reset()
	c := newClient(t, srv.Handler())
	page := c.postForm("/request", url.Values{"email": {staffOnlyMember}})
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), staffOnlyMember) || sentCount(sender) != 0 {
		t.Errorf("request for %s = %d with %d codes sent; want the ordinary page and no code", staffOnlyMember, page.Code, sentCount(sender))
	}
	newClient(t, srv.Handler()).postForm("/request", url.Values{"email": {anyAddressMember}})
	if sentCount(sender) != 1 {
		t.Errorf("request for %s sent %d codes, want 1", anyAddressMember, sentCount(sender))
	}
}

// An outsider is not added to an any-address list that a staff-only list includes,
// directly or through another group, since the staff-only list would then admit
// them. Staff are added as usual.
func TestOutsiderRefusedOnAListAStaffOnlyListIncludes(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := staffOnlyListServer(t, nil)
	ctx := context.Background()
	for _, g := range []string{"middle", "inner"} {
		if err := srv.store.CreateGroup(ctx, g, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := srv.store.AddGroupInclude(ctx, "planka-admins", "middle"); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.AddGroupInclude(ctx, "middle", "inner"); err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{"middle", "inner"} {
		if r, refused := srv.targetRefusal(ctx, g); !refused || r != refusedIncluded {
			t.Errorf("%s: refusal %q %v, want %q", g, r, refused, refusedIncluded)
		}
	}
	if _, refused := srv.targetRefusal(ctx, "bg_warehouse"); refused {
		t.Error("a list no staff-only list includes is refused")
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	tok := extractCSRF(t, c.get("/admin/groups/new", nil).Body.String())
	body := c.postForm("/admin/groups/inner/members", url.Values{"csrf": {tok}, "emails": {strangerAddr + "\nstaff@example.com"}}).Body.String()
	if !strings.Contains(body, "Cannot be added (1)") || !strings.Contains(body, refusedIncluded) {
		t.Errorf("the confirmation page does not refuse the outsider:\n%s", body)
	}
	c.postForm("/admin/groups/inner/members/confirm", url.Values{"csrf": {tok}, "add": {strangerAddr, "staff@example.com"}})
	if m, _ := srv.store.ListGroupMembers(ctx, "inner"); len(m) != 1 || m[0] != "staff@example.com" {
		t.Errorf("inner members = %v, want only the staff member", m)
	}
}

// neverLoaded makes every read of the role assignments fail and forgets the
// copy in memory, so the role data has never been read.
func neverLoaded(srv *Server) {
	srv.store = assignmentsReadFail{srv.store}
	srv.roleCache.mu.Lock()
	srv.roleCache.ok, srv.roleCache.have, srv.roleCache.state = false, false, roleState{}
	srv.roleCache.mu.Unlock()
}

// While the role data has never been read, the gateway cannot tell which
// lists are closed, so it fails closed: every group is refused for a
// hand-added outsider, and an include is not kept, while staff are still
// added.
func TestNeverLoadedRefusesTargetsOutsidersAndIncludes(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := staffOnlyListServer(t, nil)
	ctx := context.Background()
	for _, g := range []string{"collaborators", "staff-list"} {
		if err := srv.store.CreateGroup(ctx, g, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := srv.store.AddGroupMembers(ctx, "collaborators", []string{strangerAddr}); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	tok := extractCSRF(t, c.get("/admin/groups/new", nil).Body.String())
	neverLoaded(srv)

	for _, g := range []string{"bg_warehouse", "planka-users"} {
		if r, refused := srv.targetRefusal(ctx, g); !refused || r != refusedUnreadable {
			t.Errorf("%s: refusal %q %v, want %q", g, r, refused, refusedUnreadable)
		}
	}
	c.postForm("/admin/groups/bg_warehouse/members/confirm", url.Values{"csrf": {tok}, "add": {strangerAddr, "staff@example.com"}})
	// Staff are told apart by the domain groups, which cannot be read, so
	// nobody is taken as staff and nobody is added.
	if m, _ := srv.store.ListGroupMembers(ctx, "bg_warehouse"); len(m) != 0 {
		t.Errorf("bg_warehouse members = %v, want none while staff cannot be told apart", m)
	}
	c.postForm("/admin/groups/staff-list/includes", url.Values{"csrf": {tok}, "included": {"collaborators"}})
	if inc, _ := srv.store.ListGroupIncludes(ctx); len(inc["staff-list"]) != 0 {
		t.Errorf("an include was kept while the role data could not be read: %v", inc["staff-list"])
	}
}
