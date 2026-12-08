package server

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/policy"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// A person who may sign in only because of an app role is a member, decided
// by their roles. An allow-listed person is unaffected.
func TestRoleOnlyPersonIsAMember(t *testing.T) {
	srv, sender := rolesServer(t, "")
	ctx := context.Background()
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: "p@partner.org", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	if err := srv.store.CreateGroup(ctx, "fellows", ""); err != nil {
		t.Fatal(err)
	}
	if err := addGroupMember(ctx, srv.store, "fellows", "p@partner.org"); err != nil {
		t.Fatal(err)
	}

	p := newClient(t, srv.Handler())
	loginAs(t, p, sender, "p@partner.org", nil)
	if id := sessionOf(t, srv, p); id.Kind != session.KindMember || !strings.HasPrefix(id.Groups, authz.RoleGuest+",") {
		t.Fatalf("role-only session: kind %q, groups %q; want member, guest tier", id.Kind, id.Groups)
	}
	rec := p.get("/verify", withHost(roleGuard("enquiries", "admin"), "enquiries.example.com"))
	if rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "admin" {
		t.Fatalf("role guard = %d, roles %q; want 200, admin", rec.Code, rec.Header().Get("Remote-Roles"))
	}
	if g := sessionOf(t, srv, p).Groups; g == authz.RoleUser || authz.HasGroup(g, authz.RoleUser) {
		t.Errorf("a member's session carries %q", g)
	}

	// The allow-listed person is exactly as before.
	u := newClient(t, srv.Handler())
	loginAs(t, u, sender, "user@example.com", nil)
	if id := sessionOf(t, srv, u); id.Kind != "" || id.Groups != authz.RoleUser {
		t.Errorf("allow-listed session: kind %q, groups %q", id.Kind, id.Groups)
	}
	for _, h := range []map[string]string{withHost(roleGuard("enquiries", ""), "enquiries.example.com")} {
		if rec := u.get("/verify", h); rec.Code != http.StatusOK || sessionOf(t, srv, u).Groups != authz.RoleUser {
			t.Errorf("allow-listed person on %v = %d, groups %q", h, rec.Code, sessionOf(t, srv, u).Groups)
		}
	}
}

// An invitee who accepts through the invitation's code step is a member too.
func TestInviteeIsAMember(t *testing.T) {
	// Standard build only: invitations are closed in the demonstration build.
	standardOnly(t)
	srv, sender, ml, c := inviteAdmin(t)
	invite(t, c, adminInviteForm("k.lee@metro.example"))
	link := inviteLinkIn(t, ml.waitFor(1, invitationsTo("k.lee@metro.example"))[0])
	p := newClient(t, srv.Handler())
	sender.reset()
	p.postForm("/invite/send", url.Values{"token": {strings.TrimPrefix(link, "/invite/")}})
	rec := p.postForm("/verify-code", url.Values{"code": {sender.code()}})
	if rec.Code != http.StatusFound {
		t.Fatalf("verify-code = %d", rec.Code)
	}
	if id := sessionOf(t, srv, p); id.Kind != session.KindMember {
		t.Fatalf("invitee session kind = %q, want member", id.Kind)
	}
	if done := html.UnescapeString(p.get(rec.Header().Get("Location"), nil).Body.String()); !strings.Contains(done, "Your invitation has been accepted") {
		t.Errorf("done page:\n%s", done)
	}
	if rec := p.get("/verify", withHost(roleGuard("enquiries", "admin"), "enquiries.example.com")); rec.Code != http.StatusOK {
		t.Errorf("invitee on the role guard = %d, want 200", rec.Code)
	}
}

// Renewal keeps a member a member, turns a member who is now staff into an
// ordinary session at once, and turns a normal session whose address is no
// longer staff but holds a role into a member at once.
func TestMemberTierAtRenewal(t *testing.T) {
	srv, sender := rolesServer(t, "")
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignPerson, Ref: "p@partner.org", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com", How: store.AssignedByAdmin})
	start := time.Now()
	srv.now = func() time.Time { return start }
	p := newClient(t, srv.Handler())
	loginAs(t, p, sender, "p@partner.org", nil)
	a := newClient(t, srv.Handler())
	loginAs(t, a, sender, "amy@example.com", nil)

	// A scheduled renewal keeps the member's kind and tier.
	later := start.Add(srv.cfg.SessionRenew + time.Minute)
	srv.now = func() time.Time { return later }
	before := sessionOf(t, srv, p).Iat
	if rec := p.get("/verify", roleGuard("enquiries", "")); rec.Code != http.StatusOK {
		t.Fatalf("member after renewal = %d", rec.Code)
	}
	if id := sessionOf(t, srv, p); id.Iat == before || id.Kind != session.KindMember || !strings.HasPrefix(id.Groups, authz.RoleGuest) {
		t.Errorf("renewed member: iat %d (was %d), kind %q, groups %q", id.Iat, before, id.Kind, id.Groups)
	}

	// Staff change: partner.org's domain group is given a role, and
	// example.com's loses its own.
	mustDomainGroup(t, srv, "partner-staff", "partner.org")
	mustAssign(t, srv, store.RoleAssignment{App: staffHarnessApp, Role: "user", Kind: store.AssignDomainGroup, Ref: "partner-staff"})
	unseedStaff(t, srv)
	if rec := p.get("/verify", roleGuard("enquiries", "")); rec.Code != http.StatusOK || sessionOf(t, srv, p).Groups != authz.RoleUser {
		t.Errorf("member now staff = %d, groups %q; want 200, user", rec.Code, sessionOf(t, srv, p).Groups)
	}
	if id := sessionOf(t, srv, p); id.Kind != "" {
		t.Errorf("kind once staff = %q, want ordinary", id.Kind)
	}
	a.get("/verify", roleGuard("enquiries", ""))
	if id := sessionOf(t, srv, a); id.Kind != session.KindMember {
		t.Errorf("kind once no longer staff = %q, want member", id.Kind)
	}
	if rec := a.get("/verify", roleGuard("enquiries", "")); rec.Code != http.StatusOK {
		t.Errorf("former staff member with a role on the role guard = %d, want 200", rec.Code)
	}
}

// A list assignment matches real list membership only, never the tier token
// in a session's groups, even if a group under a reserved name was given a
// role behind the admin pages' back.
func TestListAssignmentIgnoresTierToken(t *testing.T) {
	srv, sender := rolesServer(t, "")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	wantDenied(t, "before the assignment", c.get("/verify", roleGuard("enquiries", "")))
	// The assignment the store now refuses, put straight into the cache.
	st := srv.roleData(context.Background())
	for _, tier := range []string{authz.RoleUser, authz.RoleAdmin, authz.RoleGuest} {
		st.assignments = append(st.assignments, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignList, Ref: tier})
	}
	srv.roleCache.mu.Lock()
	srv.roleCache.state, srv.roleCache.at, srv.roleCache.ok = st, srv.now(), true
	srv.roleCache.mu.Unlock()
	wantDenied(t, "a list assignment named after the tier", c.get("/verify", roleGuard("enquiries", "")))
	if got := policy.Lists("guest,fellows,user,admin"); len(got) != 1 || !got["fellows"] {
		t.Errorf("policy.Lists = %v, want fellows only", got)
	}
}
