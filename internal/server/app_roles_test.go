package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

const testAppRoles = "caffeine\tuser\tUser\tcaffeine.{$DOMAIN}\n" +
	"caffeine\tadmin\tAdministrator\tcaffeine.{$DOMAIN}\n" +
	"enquiries\tuser\tUser\tenquiries.{$DOMAIN}\n" +
	"enquiries\tadmin\tAdministrator\tenquiries.{$DOMAIN}\n" +
	"nd\tuser\tUser\tnd.{$DOMAIN}\n" +
	"orphan\tadmin\tAdministrator\torphan.{$DOMAIN}\n" // no user role: left out

// rolesServer is the standard test server with the app-roles manifest above
// and, when networks is not empty, NETWORK_RANGES. The test client connects
// from 10.0.0.1.
func rolesServer(t testing.TB, networks string) (*Server, *captureSender) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(testAppRoles), 0o600); err != nil {
		t.Fatal(err)
	}
	ranges, err := config.ParseNetworkRanges(networks)
	if err != nil {
		t.Fatal(err)
	}
	return testServerWith(t, func(c *config.Config) {
		c.AppRolesFile = path
		c.NetworkRanges = ranges
		c.NetworkNames = config.NetworkNamesAsWritten(networks)
	})
}

// roleGuard is the headers a role guard on the app's own host sends.
func roleGuard(app, role string) map[string]string {
	h := map[string]string{"X-Auth-App": app, "X-Forwarded-Host": app + ".example.com"}
	if role != "" {
		h["X-Auth-Role"] = role
	}
	return h
}

func mustAssign(t testing.TB, srv *Server, a store.RoleAssignment) {
	t.Helper()
	if err := addRoleAssignment(context.Background(), srv.store, a); err != nil {
		t.Fatalf("assign %+v: %v", a, err)
	}
	srv.forgetRoles()
}

func mustDomainGroup(t testing.TB, srv *Server, name string, domains ...string) {
	t.Helper()
	ctx := context.Background()
	if err := srv.store.CreateGroupOfKind(ctx, name, "", store.GroupKindDomain); err != nil {
		t.Fatal(err)
	}
	for _, d := range domains {
		if err := srv.store.AddGroupDomain(ctx, name, d); err != nil {
			t.Fatal(err)
		}
	}
}

func wantDenied(t *testing.T, what string, rec interface {
	Result() *http.Response
}) {
	t.Helper()
	res := rec.Result()
	if res.StatusCode != http.StatusFound || !strings.Contains(res.Header.Get("Location"), "/denied?rd=") {
		t.Errorf("%s: status %d to %q, want a redirect to /denied", what, res.StatusCode, res.Header.Get("Location"))
	}
}

func TestRoleGuardDomainGroup(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServer(t, "")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)

	rec := c.get("/verify", roleGuard("caffeine", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("user role by domain = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Remote-Roles"); got != "user" {
		t.Errorf("Remote-Roles = %q, want user", got)
	}
	if got := rec.Header().Get("Remote-Email"); got != "user@example.com" {
		t.Errorf("Remote-Email = %q", got)
	}
	// Apps decide by Remote-Roles; the gateway sends no groups.
	if got, sent := rec.Header()["Remote-Groups"]; sent {
		t.Errorf("Remote-Groups = %q, want none", got)
	}
	wantDenied(t, "admin role not held", c.get("/verify", roleGuard("caffeine", "admin")))
	wantDenied(t, "another app", c.get("/verify", roleGuard("enquiries", "")))
}

func TestRoleGuardRefusesMisconfiguredGuards(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServer(t, "")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)

	wantDenied(t, "unknown app", c.get("/verify", roleGuard("nope", "")))
	wantDenied(t, "undeclared role", c.get("/verify", roleGuard("caffeine", "editor")))
	wantDenied(t, "app without a user role", c.get("/verify", roleGuard("orphan", "admin")))
	wantDenied(t, "a role with no app", c.get("/verify", map[string]string{"X-Auth-Role": "user", "X-Forwarded-Host": "caffeine.example.com"}))
	// A guard that names no app, as the older guards did, is refused.
	wantDenied(t, "no app", c.get("/verify", map[string]string{"X-Auth-Policy": "any", "X-Forwarded-Host": "caffeine.example.com"}))
	wantDenied(t, "no headers", c.get("/verify", nil))
}

// A guard asking for a role the manifest does not declare is refused as a
// misconfigured guard, before any role is looked at, even for a person who
// holds a left-over assignment of that name. The later role check would
// refuse it too, so only the log line tells the two apart; the mutation
// catalogue (SM39) found that nothing held the earlier refusal.
func TestUndeclaredRoleGuardIsRefusedAsAGuard(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServer(t, "")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "editor", Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	logs := proclogtest.Capture(t)

	wantDenied(t, "undeclared role", c.get("/verify", roleGuard("caffeine", "editor")))
	lines := refusalLines(t, logs, refusedGuard)
	if len(lines) != 1 || !strings.Contains(lines[0], "problem=not in the app roles manifest") || !strings.Contains(lines[0], "role=editor") {
		t.Errorf("guard refusals = %q, want one for the undeclared role", lines)
	}
	if got := refusalLines(t, logs, refusedRole); len(got) != 0 {
		t.Errorf("role refusals = %q, want none: the guard is refused before any role is looked at", got)
	}
}

func TestRoleGuardRefusedWhenModelOff(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	wantDenied(t, "no manifest", c.get("/verify", roleGuard("caffeine", "")))
}

func TestAnyRoleAdmitsTheUserRole(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServer(t, "")
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	for _, role := range []string{"", "admin"} {
		rec := c.get("/verify", roleGuard("enquiries", role))
		if rec.Code != http.StatusOK {
			t.Fatalf("role %q = %d, want 200", role, rec.Code)
		}
		if got := rec.Header().Get("Remote-Roles"); got != "admin" {
			t.Errorf("Remote-Roles = %q, want admin", got)
		}
	}
}

func TestRoleGuardNetworkWithoutSession(t *testing.T) {
	srv, _ := rolesServer(t, "rdh=10.0.0.0/8")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	c := newClient(t, srv.Handler())

	rec := c.get("/verify", roleGuard("nd", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("inside the network = %d, want 200", rec.Code)
	}
	// Sent, but empty, so a guard's copy of each header is empty rather
	// than Caddy's placeholder text.
	for _, k := range []string{"Remote-User", "Remote-Email"} {
		if got, sent := rec.Header()[k]; !sent || len(got) != 1 || got[0] != "" {
			t.Errorf("%s = %q for a request with no session, want one empty value", k, got)
		}
	}
	if got, sent := rec.Header()["Remote-Groups"]; sent {
		t.Errorf("Remote-Groups = %q, want none", got)
	}
	if got := rec.Header().Get("Remote-Roles"); got != "user" {
		t.Errorf("Remote-Roles = %q, want user", got)
	}
	// Caddy appends the real peer, so a client's own X-Forwarded-For entry
	// cannot place it inside the network.
	h := roleGuard("nd", "")
	h["X-Forwarded-For"] = "10.1.1.1, 203.0.113.9"
	rec = c.get("/verify", h)
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login?") {
		t.Errorf("outside the network = %d to %q, want a redirect to sign in", rec.Code, rec.Header().Get("Location"))
	}
	// A role the network does not hold still needs a sign-in.
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignGuests})
	if rec := c.get("/verify", roleGuard("caffeine", "")); rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login?") {
		t.Errorf("no network role = %d to %q, want sign in", rec.Code, rec.Header().Get("Location"))
	}
	// An undeclared app or role is answered as a declared one that nobody
	// holds: a sign-in with the role guard's mark and no hint, so names
	// cannot be tried out. Once signed in, it is refused.
	for _, g := range []map[string]string{roleGuard("nope", ""), roleGuard("caffeine", "editor"), roleGuard("enquiries", "admin")} {
		rec := c.get("/verify", g)
		loc := rec.Header().Get("Location")
		if rec.Code != http.StatusFound || !strings.HasSuffix(loc, "&rqr=1") || !strings.Contains(loc, "/login?") {
			t.Errorf("%v without a session = %d to %q, want sign in with rqr=1 alone", g, rec.Code, loc)
		}
	}
}

// A network written as an IPv4-mapped range admits the IPv4 addresses it
// names, which is how the client address is read.
func TestRoleGuardNetworkWrittenAsMappedRange(t *testing.T) {
	srv, _ := rolesServer(t, "rdh=::ffff:10.0.0.0/104")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	c := newClient(t, srv.Handler())
	if rec := c.get("/verify", roleGuard("nd", "")); rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "user" {
		t.Fatalf("inside a network written as a mapped range = %d %q, want 200 user", rec.Code, rec.Header().Get("Remote-Roles"))
	}
}

func TestRoleGuardBreakGlassCard(t *testing.T) {
	standardOnly(t)
	srv, _ := rolesServer(t, "")
	mustDomainGroup(t, srv, "everyone", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "everyone"})
	token := mintCardFor(t, srv, "Lab 1", "bg_lab", "nd")
	c := newClient(t, srv.Handler())
	if rec := c.scan(token); rec.Code != http.StatusFound {
		t.Fatalf("scan = %d, want 302", rec.Code)
	}
	rec := c.get("/verify", roleGuard("nd", ""))
	if rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "user" {
		t.Fatalf("card's own app = %d, roles %q; want 200, user", rec.Code, rec.Header().Get("Remote-Roles"))
	}
	wantDenied(t, "card on another app", c.get("/verify", roleGuard("caffeine", "")))

	// A card that still targets a group opens no role.
	legacy := mintCode(t, srv, "Lab 2", "bg_lab2")
	srv.forgetRoles()
	c2 := newClient(t, srv.Handler())
	c2.scan(legacy)
	wantDenied(t, "group card on a role guard", c2.get("/verify", roleGuard("nd", "")))
}

func TestSignInByRole(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServer(t, "")
	ctx := context.Background()
	now := time.Now()
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: "p@partner.org", How: store.AssignedByInvite, Until: now.Add(24 * time.Hour)})
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: "old@partner.org", How: store.AssignedByInvite, Until: now.Add(-time.Hour)})
	if err := srv.store.CreateGroup(ctx, "exec", ""); err != nil {
		t.Fatal(err)
	}
	if err := addGroupMember(ctx, srv.store, "exec", "x@partner.org"); err != nil {
		t.Fatal(err)
	}
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignList, Ref: "exec"})
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignGuests})

	cases := []struct {
		email string
		want  string
	}{
		{"user@example.com", authz.RoleUser},   // the allow-list, as before
		{"p@partner.org", authz.RoleMember},    // a current person assignment
		{"x@partner.org", authz.RoleMember},    // a list assigned to a role
		{"old@partner.org", authz.RoleDeny},    // an ended assignment
		{"nobody@partner.org", authz.RoleDeny}, // a guests role is not a reason to sign in
	}
	for _, c := range cases {
		if got := srv.loginRole(ctx, c.email, false); got != c.want {
			t.Errorf("loginRole(%q) = %q, want %q", c.email, got, c.want)
		}
	}

	// A person outside the allow-list signs in, keeps the session across
	// requests, and holds the role.
	cl := newClient(t, srv.Handler())
	loginAs(t, cl, sender, "p@partner.org", nil)
	for i := 0; i < 2; i++ {
		rec := cl.get("/verify", roleGuard("enquiries", "admin"))
		if rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "admin" {
			t.Fatalf("request %d: %d, roles %q; want 200, admin", i, rec.Code, rec.Header().Get("Remote-Roles"))
		}
	}

}

// Remote-Roles lists every role held, separated by commas, as the apps split it.
func TestRemoteRolesAreCommaSeparated(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServer(t, "")
	for _, role := range []string{"admin", "user"} {
		mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: role, Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	rec := c.get("/verify", roleGuard("enquiries", ""))
	if got := rec.Header().Get("Remote-Roles"); got != "admin,user" {
		t.Errorf("Remote-Roles = %q, want admin,user", got)
	}
}

// An app role is held as assigned, whether or not a gateway administrator
// has taken the second step: the step guards the gateway's own pages, and an
// app sees the same roles for a gateway administrator as for anyone else
// (owner's choice, 2026-11-19; Planka re-applies roles on every request).
func TestAppRolesIgnoreTheAdminStep(t *testing.T) {
	standardOnly(t)
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(testAppRoles), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.AppRolesFile = path
		c.TOTPEnabled = true
		c.AdminEmails = []string{"admin@example.com"}
	})
	for _, who := range []string{"admin@example.com", "user@example.com"} {
		mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: who, How: store.AssignedByAdmin})
	}
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	for _, role := range []string{"admin", ""} {
		rec := admin.get("/verify", roleGuard("enquiries", role))
		if rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "admin" {
			t.Errorf("admin without the step, guard role %q = %d %q, roles %q; want 200, admin", role, rec.Code, rec.Header().Get("Location"), rec.Header().Get("Remote-Roles"))
		}
	}
	if rec := admin.get("/admin", nil); rec.Code == http.StatusOK {
		t.Errorf("admin without the step reached the gateway's admin pages")
	}
	other := newClient(t, srv.Handler())
	loginAs(t, other, sender, "user@example.com", nil)
	if rec := other.get("/verify", roleGuard("enquiries", "admin")); rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "admin" {
		t.Errorf("non-gateway-admin holder = %d, roles %q; want 200, admin", rec.Code, rec.Header().Get("Remote-Roles"))
	}
}

// A guard is bound to its app's hosts: a guard naming an app on any other
// host (one copied onto another site) is refused once signed in, and with no
// session admits nobody through a network and is sent to sign in with the
// role guard's mark alone, as for an undeclared app.
func TestRoleGuardBoundToTheAppsHosts(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServer(t, "rdh=10.0.0.0/8")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	anon := newClient(t, srv.Handler())
	if rec := anon.get("/verify", roleGuard("nd", "")); rec.Code != http.StatusOK {
		t.Fatalf("network on the app's host = %d, want 200", rec.Code)
	}
	for _, host := range []string{"other.example.com", "auth.example.com", "", "ND.example.com:443"} {
		rec := anon.get("/verify", withHost(roleGuard("nd", ""), host))
		if host == "ND.example.com:443" {
			if rec.Code != http.StatusOK {
				t.Errorf("network on the app's host with a port and capitals = %d, want 200", rec.Code)
			}
			continue
		}
		if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound || !strings.Contains(loc, "/login?") || !strings.HasSuffix(loc, "&rqr=1") {
			t.Errorf("network on host %q = %d to %q, want sign in with rqr=1 alone", host, rec.Code, loc)
		}
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	if rec := c.get("/verify", roleGuard("enquiries", "")); rec.Code != http.StatusOK {
		t.Fatalf("holder on the app's host = %d, want 200", rec.Code)
	}
	wantDenied(t, "holder on another app's host", c.get("/verify", withHost(roleGuard("enquiries", ""), "caffeine.example.com")))
	wantDenied(t, "holder with no host", c.get("/verify", withHost(roleGuard("enquiries", ""), "")))
}
