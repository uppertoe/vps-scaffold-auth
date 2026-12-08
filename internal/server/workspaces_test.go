package server

import (
	"context"
	"html"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// wsAppRoles adds two @tenant apps to the test manifest: ledger, with a User
// and an Administrator role and an admin area, and atlas, with a User role
// only. caffeine and the others stay app-wide.
const wsAppRoles = testAppRoles +
	"ledger\tuser\tUser\tledger.{$DOMAIN}\n" +
	"ledger\tadmin\tAdministrator\tledger.{$DOMAIN}\n" +
	"@tenant\tledger\n" +
	"@path\tledger\t/admin/*\tadmin\n" +
	"@path\tledger\t*\tuser\n" +
	"atlas\tuser\tUser\tatlas.{$DOMAIN}\n" +
	"@tenant\tatlas\n"

// wsServer is the roles test server with the manifest above, NETWORK_RANGES
// rdh=10.0.0.0/8 (the test client's own network), both signers, a second
// administrator, and a clock the test can move. Workspaces are the standard
// build's: a demonstration build signs its persona's tenant instead (G94),
// so these tests run in the standard build alone.
func wsServer(t *testing.T, adjust func(*config.Config)) (*Server, *captureSender, *wsClock) {
	t.Helper()
	standardOnly(t)
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(wsAppRoles), 0o600); err != nil {
		t.Fatal(err)
	}
	ranges, err := config.ParseNetworkRanges("rdh=10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.AppRolesFile = path
		c.NetworkRanges = ranges
		c.NetworkNames = config.NetworkNamesAsWritten("rdh=10.0.0.0/8")
		c.AdminEmails = []string{"admin@example.com", "boss@example.com"}
		if adjust != nil {
			adjust(c)
		}
	})
	withSigner(t, srv)
	withMLDSASigner(t, srv)
	clk := &wsClock{now: time.Now().Truncate(time.Second)}
	srv.now = clk.Now
	return srv, sender, clk
}

type wsClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *wsClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *wsClock) add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func mustWorkspace(t *testing.T, srv *Server, app, id string) {
	t.Helper()
	if err := srv.store.CreateWorkspace(context.Background(), store.Workspace{App: app, ID: id, Name: "The " + id + " workspace", CreatedAt: srv.now()},
		store.AdminEvent{Actor: "test", Action: store.AdminActionWorkspaceCreate, CreatedAt: srv.now()}); err != nil {
		t.Fatalf("workspace %s/%s: %v", app, id, err)
	}
	srv.forgetRoles()
}

func mustMember(t *testing.T, srv *Server, app, ws, email string, until time.Time, roles ...string) {
	t.Helper()
	ctx := context.Background()
	ev := store.AdminEvent{Actor: "test", Action: store.AdminActionWorkspaceMemberAdd, CreatedAt: srv.now()}
	if err := srv.store.PutWorkspaceMember(ctx, store.WorkspaceMember{App: app, Workspace: ws, Email: email, Until: until, CreatedAt: srv.now()}, ev); err != nil {
		t.Fatalf("member %s in %s/%s: %v", email, app, ws, err)
	}
	for _, r := range roles {
		if err := srv.store.GiveWorkspaceRole(ctx, store.WorkspaceRole{App: app, Workspace: ws, Email: email, Role: r, CreatedAt: srv.now()}, ev); err != nil {
			t.Fatalf("role %s for %s in %s/%s: %v", r, email, app, ws, err)
		}
	}
	srv.forgetRoles()
}

// noteTenant is the tenant both notes of an admitted answer carry, and
// whether they carry one; the two notes must agree.
func noteTenant(t *testing.T, what string, rec *httptest.ResponseRecorder) (string, bool) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d (%s), want 200", what, rec.Code, rec.Header().Get("Location"))
	}
	var got []string
	for _, h := range []string{"Remote-Assertion", "Remote-Assertion-ML-DSA-87"} {
		v, ok := noteKeys(t, what, rec.Result().Header.Get(h))["tenant"]
		if !ok {
			got = append(got, "")
			continue
		}
		got = append(got, string(v))
	}
	if got[0] != got[1] {
		t.Fatalf("%s: the notes disagree on the tenant: %q and %q", what, got[0], got[1])
	}
	if v := rec.Result().Header.Values("Remote-Tenant"); len(v) != 0 {
		t.Errorf("%s: the answer sends Remote-Tenant %q", what, v)
	}
	if got[0] == "" {
		return "", false
	}
	return strings.Trim(got[0], `"`), true
}

func wantTenant(t *testing.T, what string, rec *httptest.ResponseRecorder, tenant, roles string) {
	t.Helper()
	got, ok := noteTenant(t, what, rec)
	if !ok || got != tenant {
		t.Errorf("%s: tenant %q (present %v), want %q", what, got, ok, tenant)
	}
	if r := rec.Header().Get("Remote-Roles"); r != roles {
		t.Errorf("%s: roles %q, want %q", what, r, roles)
	}
}

func wantWsDenied(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/denied") {
		t.Fatalf("%s: status %d to %q, want the denied page", what, rec.Code, rec.Header().Get("Location"))
	}
	for _, h := range []string{"Remote-User", "Remote-Assertion", "Remote-Assertion-ML-DSA-87"} {
		if v := rec.Result().Header.Get(h); v != "" {
			t.Errorf("%s: a refusal sent %s", what, h)
		}
	}
}

func wantChoice(t *testing.T, what string, rec *httptest.ResponseRecorder, app string) {
	t.Helper()
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusFound || !strings.HasPrefix(loc, "https://auth.example.com/workspace?") || !strings.Contains(loc, "app="+app) {
		t.Fatalf("%s: status %d to %q, want the choice page for %s", what, rec.Code, loc, app)
	}
	if v := rec.Result().Header.Get("Remote-Assertion"); v != "" {
		t.Errorf("%s: the choice page's redirect carries a note", what)
	}
}

// choose opens the choice page for app and posts the choice of ws with its
// form token.
func choose(t *testing.T, c *client, app, ws string) *httptest.ResponseRecorder {
	t.Helper()
	page := c.get("/workspace?app="+app+"&rd="+url.QueryEscape("https://"+app+".example.com/x"), nil)
	if page.Code != http.StatusOK {
		t.Fatalf("choice page = %d", page.Code)
	}
	return c.postForm("/workspace", url.Values{"csrf": {extractCSRF(t, page.Body.String())}, "app": {app}, "workspace": {ws},
		"rd": {"https://" + app + ".example.com/x"}})
}

// The tenant comes only from a membership: no header, query, cookie or form
// sets or changes it, a non-member is refused whatever they send, and a
// member's tenant is their own workspace whatever they send.
func TestTenantComesOnlyFromMembership(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustWorkspace(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")

	forged := roleGuard("ledger", "")
	for _, h := range []string{"Remote-Tenant", "X-Remote-Tenant", "Tenant", "X-Auth-Tenant", "Remote_Tenant"} {
		forged[h] = "south"
	}
	forged["X-Forwarded-Uri"] = "/?tenant=south&workspace=south"

	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	amy.cookies["tenant"] = &http.Cookie{Name: "tenant", Value: "south"}
	amy.cookies["workspace"] = &http.Cookie{Name: "workspace", Value: "south"}
	wantTenant(t, "a member with forged headers, query and cookies", amy.get("/verify?tenant=south", forged), "north", "user")

	bob := newClient(t, srv.Handler())
	loginAs(t, bob, sender, "bob@example.com", nil)
	bob.cookies["tenant"] = &http.Cookie{Name: "tenant", Value: "north"}
	f2 := roleGuard("ledger", "")
	f2["Remote-Tenant"] = "north"
	wantWsDenied(t, "a non-member with a forged tenant", bob.get("/verify?tenant=north", f2))
}

// A member of two workspaces of an app chooses one; while it is chosen the
// note carries its tenant and its roles alone, never the other's.
func TestMemberOfTwoNeverGetsTheOthersRoles(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustWorkspace(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user", "admin")

	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantChoice(t, "before a choice", amy.get("/verify", roleGuard("ledger", "")), "ledger")

	if rec := choose(t, amy, "ledger", "north"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://ledger.example.com/x" {
		t.Fatalf("choosing north = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	wantTenant(t, "north chosen", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	wantWsDenied(t, "north chosen, at south's administrator role", amy.get("/verify", roleGuard("ledger", "admin")))

	// Switching to south changes the next note, tenant and roles together.
	choose(t, amy, "ledger", "south")
	wantTenant(t, "south chosen", amy.get("/verify", roleGuard("ledger", "admin")), "south", "admin,user")
	choose(t, amy, "ledger", "north")
	wantTenant(t, "back to north", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
}

// A move between workspaces (an administrator takes one membership and
// gives another) changes the very next note.
func TestMoveBetweenWorkspacesChangesTheNextNote(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustWorkspace(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantTenant(t, "in north", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	if err := srv.store.RemoveWorkspaceMember(context.Background(), "ledger", "north", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user", "admin")
	wantTenant(t, "moved to south", amy.get("/verify", roleGuard("ledger", "")), "south", "admin,user")
}

// A forged choice is refused and changes nothing: a workspace the person is
// not a member of, one of another app with the same ID, a retired one, and
// one of an app that does not use workspaces.
func TestForgedChoiceIsRefused(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustWorkspace(t, srv, "ledger", "south")
	mustWorkspace(t, srv, "ledger", "east")
	mustWorkspace(t, srv, "atlas", "west")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "atlas", "west", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "east", "bob@example.com", time.Time{}, "user")

	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	page := amy.get("/workspace?app=ledger", nil)
	csrf := extractCSRF(t, page.Body.String())
	for _, tc := range []struct{ what, app, ws string }{
		{"a workspace held by someone else", "ledger", "east"},
		{"another app's workspace", "ledger", "west"},
		{"a workspace that does not exist", "ledger", "nowhere"},
		{"an app that does not use workspaces", "caffeine", "north"},
	} {
		rec := amy.postForm("/workspace", url.Values{"csrf": {csrf}, "app": {tc.app}, "workspace": {tc.ws}})
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want a refusal", tc.what, rec.Code)
		}
		if got, err := srv.store.WorkspaceChoice(context.Background(), sessionOf(t, srv, amy).SID, tc.app); err != nil || got != "" {
			t.Errorf("%s: the choice %q was stored (%v)", tc.what, got, err)
		}
	}
	wantChoice(t, "after the forged choices", amy.get("/verify", roleGuard("ledger", "")), "ledger")

	// A choice stored for a workspace the person does not hold (written to
	// the store directly, as a forged or stale row would be) is not taken
	// up, and is forgotten.
	sid := sessionOf(t, srv, amy).SID
	if err := srv.store.SetWorkspaceChoice(context.Background(), sid, "ledger", "east"); err != nil {
		t.Fatal(err)
	}
	wantChoice(t, "with a stored choice of another's workspace", amy.get("/verify", roleGuard("ledger", "")), "ledger")
	if got, _ := srv.store.WorkspaceChoice(context.Background(), sid, "ledger"); got != "" {
		t.Errorf("the stale choice %q was kept", got)
	}
	if page := html.UnescapeString(amy.get("/workspace?app=ledger", nil).Body.String()); strings.Contains(page, "The east workspace") || strings.Contains(page, "The west workspace") {
		t.Error("the choice page names a workspace the person is not a member of in this app")
	}
}

// A switch is a same-origin post with the form token: one without the
// token, with another session's token, or from another origin is refused
// and changes nothing.
func TestSwitchNeedsTheFormToken(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustWorkspace(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	choose(t, amy, "ledger", "north")
	sid := sessionOf(t, srv, amy).SID

	if rec := amy.postForm("/workspace", url.Values{"app": {"ledger"}, "workspace": {"south"}}); rec.Code != http.StatusForbidden {
		t.Errorf("without a token: status %d, want 403", rec.Code)
	}
	mustMember(t, srv, "ledger", "north", "bob@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "bob@example.com", time.Time{}, "user")
	bob := newClient(t, srv.Handler())
	loginAs(t, bob, sender, "bob@example.com", nil)
	bobToken := extractCSRF(t, bob.get("/workspace?app=ledger", nil).Body.String())
	if rec := amy.postForm("/workspace", url.Values{"csrf": {bobToken}, "app": {"ledger"}, "workspace": {"south"}}); rec.Code != http.StatusForbidden {
		t.Errorf("with another session's token: status %d, want 403", rec.Code)
	}
	token := extractCSRF(t, amy.get("/workspace?app=ledger", nil).Body.String())
	cross := amy.postWith("/workspace", url.Values{"csrf": {token}, "app": {"ledger"}, "workspace": {"south"}},
		map[string]string{"Origin": "https://caffeine.example.com", "Sec-Fetch-Site": "same-site"})
	if cross.Code != http.StatusForbidden {
		t.Errorf("from another origin: status %d, want 403", cross.Code)
	}
	if got, _ := srv.store.WorkspaceChoice(context.Background(), sid, "ledger"); got != "north" {
		t.Errorf("the choice is %q after refused switches, want north", got)
	}
	wantTenant(t, "after the refused switches", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
}

// The choice is checked against the memberships at every request: once it
// is gone, the tenant is dropped, and the choice page is shown again (or the
// one membership left is used).
func TestChoiceIsCheckedAtEveryRequest(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	for _, ws := range []string{"north", "south", "east"} {
		mustWorkspace(t, srv, "ledger", ws)
		mustMember(t, srv, "ledger", ws, "amy@example.com", time.Time{}, "user")
	}
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	choose(t, amy, "ledger", "north")
	wantTenant(t, "north chosen", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	if err := srv.store.RemoveWorkspaceMember(context.Background(), "ledger", "north", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	wantChoice(t, "north gone, two left", amy.get("/verify", roleGuard("ledger", "")), "ledger")
	if err := srv.store.RemoveWorkspaceMember(context.Background(), "ledger", "south", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	wantTenant(t, "one left", amy.get("/verify", roleGuard("ledger", "")), "east", "user")
	// Re-adding north does not revive the forgotten choice.
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	wantChoice(t, "north given back", amy.get("/verify", roleGuard("ledger", "")), "ledger")
}

// Someone with no membership in a @tenant app is refused with the denied
// page, whatever app-wide grant they hold; a membership with no role admits
// nothing either.
func TestNoMembershipIsRefused(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustDomainGroup(t, srv, "staff", "example.com")
	// App-wide grants written to the store directly, as a row from before
	// @tenant would be.
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "admin", Kind: store.AssignPerson, Ref: "amy@example.com", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "user", Kind: store.AssignGuests})
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantWsDenied(t, "app-wide grants, no membership", amy.get("/verify", roleGuard("ledger", "")))
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{})
	wantWsDenied(t, "a membership with no role", amy.get("/verify", roleGuard("ledger", "")))
	if err := srv.store.GiveWorkspaceRole(context.Background(), store.WorkspaceRole{App: "ledger", Workspace: "north", Email: "amy@example.com", Role: "user", CreatedAt: srv.now()}, store.AdminEvent{Actor: "t", Action: "x", CreatedAt: srv.now()}); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	wantWsDenied(t, "the User role in the workspace, at an Administrator path", amy.get("/verify", roleGuard("ledger", "admin")))
	wantTenant(t, "the User role in the workspace", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
}

// An app without a @tenant line is never sent a tenant, while one with it
// is: the same person, signed in once, at both.
func TestAppWithoutTenantLineGetsNone(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	// A workspace row naming caffeine, as an app that has lost its @tenant
	// line would keep.
	mustWorkspace(t, srv, "caffeine", "north")
	mustMember(t, srv, "caffeine", "north", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	if _, ok := noteTenant(t, "caffeine", amy.get("/verify", roleGuard("caffeine", ""))); ok {
		t.Error("an app without @tenant was sent a tenant")
	}
	wantTenant(t, "ledger", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	var logs []string
	srv.warnWorkspaces(context.Background(), func(f string, a ...any) { logs = append(logs, f) })
	if len(logs) != 1 || !strings.Contains(logs[0], "does not declare @tenant") {
		t.Errorf("start-up warnings %q, want one about caffeine's kept workspaces", logs)
	}
}

// A tenant is only ever signed for its own app: a workspace ID shared by
// two apps is two workspaces, and a membership of one gives nothing in the
// other.
func TestTenantNeverSignedForAnotherApp(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustWorkspace(t, srv, "atlas", "north")
	mustWorkspace(t, srv, "atlas", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user", "admin")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	rec := amy.get("/verify", roleGuard("ledger", ""))
	wantTenant(t, "ledger", rec, "north", "admin,user")
	if aud := string(noteKeys(t, "ledger", rec.Result().Header.Get("Remote-Assertion"))["aud"]); aud != `"ledger"` {
		t.Errorf("the note's aud is %s, want ledger", aud)
	}
	wantWsDenied(t, "atlas, with ledger's north", amy.get("/verify", roleGuard("atlas", "")))
	mustMember(t, srv, "atlas", "south", "amy@example.com", time.Time{}, "user")
	rec = amy.get("/verify", roleGuard("atlas", ""))
	wantTenant(t, "atlas", rec, "south", "user")
	if aud := string(noteKeys(t, "atlas", rec.Result().Header.Get("Remote-Assertion"))["aud"]); aud != `"atlas"` {
		t.Errorf("the note's aud is %s, want atlas", aud)
	}
}

// Two apps, two tenants, one person: each app's note carries its own tenant
// and roles, through the note cache, in either order.
func TestNoteCacheTwoAppsTwoTenants(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustWorkspace(t, srv, "atlas", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "atlas", "south", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	for i := 0; i < 3; i++ {
		wantTenant(t, "ledger", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
		wantTenant(t, "atlas", amy.get("/verify", roleGuard("atlas", "")), "south", "user")
	}
}

// Removing a member ends their tenant at their next request; the end of a
// membership ends it within the role cache's 15 seconds.
func TestRemovedMemberLosesTenantAtNextRequest(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantTenant(t, "a member", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	csrf := csrfOf(t, admin, "/admin/apps/ledger")
	if rec := admin.postForm("/admin/apps/ledger/workspaces/north/members/remove", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}}); rec.Code != http.StatusFound {
		t.Fatalf("remove = %d", rec.Code)
	}
	wantWsDenied(t, "at the next request", amy.get("/verify", roleGuard("ledger", "")))
}

func TestUntilEndsTenantWithin15s(t *testing.T) {
	srv, sender, clk := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	until := clk.Now().Add(10 * time.Minute)
	mustMember(t, srv, "ledger", "north", "amy@example.com", until, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantTenant(t, "before the end", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	clk.add(10*time.Minute + roleCacheTTL)
	wantWsDenied(t, "15 seconds after the end", amy.get("/verify", roleGuard("ledger", "")))
}

// Cards, network readers and the deploy check never get a tenant, nor are
// they admitted to a @tenant app by an app-wide grant.
func TestCardAndNetworkGetNoTenant(t *testing.T) {
	srv, _, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	anon := newClient(t, srv.Handler())
	if rec := anon.get("/verify", roleGuard("ledger", "")); rec.Code == http.StatusOK {
		t.Errorf("a network reader was admitted to a @tenant app")
	}
	if _, ok := noteTenant(t, "a network reader elsewhere", anon.get("/verify", roleGuard("caffeine", ""))); ok {
		t.Error("a network reader was sent a tenant")
	}
	// A card for the @tenant app, written to the store directly: the app
	// offers no card page, so its scan grants nothing.
	token := mintCardAs(t, srv, "Ward 4", "ledger", "user")
	card := newClient(t, srv.Handler())
	card.scan(token)
	if rec := card.get("/verify", roleGuard("ledger", "")); rec.Code == http.StatusOK {
		t.Errorf("a card was admitted to a @tenant app")
	}
	smoke := smokeClient(t, srv, mintSmoke(t, srv))
	if rec := smoke.get("/verify", roleGuard("ledger", "")); rec.Code == http.StatusOK {
		t.Errorf("the deploy check was admitted to a @tenant app")
	}
}

// A workspace change needs the admin step: without it the post changes
// nothing.
func TestWorkspaceChangeNeedsAdminStep(t *testing.T) {
	standardOnly(t)
	srv, sender, _ := wsServer(t, func(c *config.Config) { c.TOTPEnabled = true })
	provisionTOTP(t, srv, "admin@example.com")
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	// The step is asked before the form token is read, so any token does.
	rec := admin.postForm("/admin/apps/ledger/workspaces", url.Values{"csrf": {"x"}, "id": {"north"}, "name": {"North"}})

	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/totp") {
		t.Fatalf("a change without the step = %d to %q, want the step", rec.Code, rec.Header().Get("Location"))
	}
	spaces, err := srv.store.ListWorkspaces(context.Background())
	if err != nil || len(spaces) != 0 {
		t.Fatalf("workspaces %+v (%v), want none", spaces, err)
	}
}

// Each workspace change is recorded in the admin audit and emailed to the
// other administrators, and none names a workspace in the email subject.
func TestWorkspaceChangeIsAuditedAndEmailed(t *testing.T) {
	standardOnly(t)
	srv, sender, _ := wsServer(t, nil)
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	post := func(path string, form url.Values) {
		t.Helper()
		form.Set("csrf", csrfOf(t, admin, "/admin/apps/ledger"))
		if rec := admin.postForm(path, form); rec.Code != http.StatusFound {
			t.Fatalf("%s = %d: %s", path, rec.Code, rec.Body.String())
		}
	}
	post("/admin/apps/ledger/workspaces", url.Values{"id": {"north"}, "name": {"North ward"}})
	post("/admin/apps/ledger/workspaces/north/members", url.Values{"email": {"amy@example.com"}})
	post("/admin/apps/ledger/workspaces/north/roles", url.Values{"email": {"amy@example.com"}, "role": {"admin"}})
	post("/admin/apps/ledger/workspaces/north/roles/remove", url.Values{"email": {"amy@example.com"}, "role": {"admin"}})
	post("/admin/apps/ledger/workspaces/north/members/remove", url.Values{"email": {"amy@example.com"}})
	post("/admin/apps/ledger/workspaces/north/retire", url.Values{})
	events, err := srv.store.ListAdminEvents(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{store.AdminActionWorkspaceCreate: false, store.AdminActionWorkspaceMemberAdd: false, store.AdminActionWorkspaceRoleGive: false,
		store.AdminActionWorkspaceRoleTake: false, store.AdminActionWorkspaceMemberRemove: false, store.AdminActionWorkspaceRetire: false}
	for _, e := range events {
		if _, ok := want[e.Action]; ok {
			want[e.Action] = true
			if e.Actor != "admin@example.com" || e.Target != "ledger:north" {
				t.Errorf("event %s: actor %q, target %q", e.Action, e.Actor, e.Target)
			}
		}
	}
	for a, seen := range want {
		if !seen {
			t.Errorf("no %s event", a)
		}
	}
	n := 0
	for _, m := range noticesAfter(sender, 6) {
		if m.Subject == "Workspaces in ledger have changed" {
			n++
			if m.To != "boss@example.com" {
				t.Errorf("a change was emailed to %s, want only the other administrator", m.To)
			}
		}
	}
	if n != 6 {
		t.Errorf("%d change emails, want one for each of the 6 changes", n)
	}
}

// The manifest cannot make anyone a member or give a workspace role: an
// unknown keyword naming a workspace is skipped, and a @tenant app's card
// lines are skipped wherever they stand.
func TestManifestCannotGrantMembership(t *testing.T) {
	standardOnly(t)
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	m := wsAppRoles +
		"@member\tledger\tnorth\tamy@example.com\n" +
		"@workspace\tledger\tnorth\n" +
		"ledger\temergency\tEmergency\tledger.{$DOMAIN}\n" +
		"@card-role\tledger\temergency\n" +
		"@card-page\tledger\t/\tHome\n"
	if err := os.WriteFile(path, []byte(m), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, sender := testServerWith(t, func(c *config.Config) { c.AppRolesFile = path })
	a := srv.appRoles.Apps["ledger"]
	if !a.Tenant || len(a.CardRoles) != 0 || len(a.CardPages) != 0 {
		t.Fatalf("ledger: tenant %v, card roles %v, card pages %v", a.Tenant, a.CardRoles, a.CardPages)
	}
	ws, err := srv.loadWorkspaces(context.Background())
	if err != nil || len(ws.Spaces)+len(ws.Members)+len(ws.Roles) != 0 {
		t.Fatalf("the manifest made workspace rows: %+v (%v)", ws, err)
	}
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	if rec := amy.get("/verify", roleGuard("ledger", "")); rec.Code == http.StatusOK {
		t.Error("the manifest's lines admitted someone")
	}
}

// An app-wide grant in a @tenant app is refused, and the refusal is shown:
// a person, a list, a domain group, a network or guests on the app's page,
// and an invitation.
func TestAppWideGrantRefusedInTenantApp(t *testing.T) {
	standardOnly(t)
	srv, sender, _ := wsServer(t, nil)
	mustDomainGroup(t, srv, "staff", "example.com")
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	want := "ledger uses workspaces, so a role in it can be given only to a member of a workspace. Nothing has been changed."
	for name, form := range map[string]url.Values{
		"a person":       {"pa.user": {"amy@example.com"}},
		"a domain group": {"g.user": {"domain_group:staff"}},
		"a network":      {"g.user": {"network:rdh"}},
		"guests":         {"g.user": {"guests:"}},
	} {
		form.Set("csrf", csrfOf(t, admin, "/admin/apps/ledger"))
		rec := admin.postForm("/admin/apps/ledger/review", form)
		page := html.UnescapeString(rec.Body.String())
		if name == "a person" && !strings.Contains(page, want) {
			t.Errorf("%s: the refusal is not shown (status %d)", name, rec.Code)
		}
		as, err := srv.store.ListRoleAssignments(context.Background(), "ledger")
		if err != nil || len(as) != 0 {
			t.Fatalf("%s: assignments %+v (%v), want none", name, as, err)
		}
	}
	w, err := srv.loadRolesWorld(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []struct{ kind, ref string }{
		{store.AssignPerson, "amy@example.com"}, {store.AssignDomainGroup, "staff"}, {store.AssignNetwork, "rdh"}, {store.AssignGuests, ""},
	} {
		if msg := srv.giveRefusal(context.Background(), w, srv.appRoles.Apps["ledger"], store.RoleAssignment{App: "ledger", Role: "user", Kind: kind.kind, Ref: kind.ref}); msg != want {
			t.Errorf("giveRefusal for %s = %q, want the workspace refusal", kind.kind, msg)
		}
	}
	if _, _, ok := srv.inviteRole("ledger:user"); ok {
		t.Error("an invitation to a @tenant app's role was accepted")
	}
	if _, _, ok := srv.inviteRole("caffeine:user"); !ok {
		t.Error("an invitation to an app-wide role was refused")
	}
	// The page shows the Workspaces section and no app-wide holders.
	page := html.UnescapeString(admin.get("/admin/apps/ledger", nil).Body.String())
	wantIn(t, page, "the app page", msgWsAdminHeading, "Each workspace is a separate account in ledger. A person holds a role only in the workspace where it is given.")
	wantOut(t, page, "the app page", "People given a role directly")
}

// Taking a role in one workspace leaves the same person's role in another
// workspace of the app as it was.
func TestRemovingRoleInOneWorkspaceLeavesTheOther(t *testing.T) {
	standardOnly(t)
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustWorkspace(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user", "admin")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user", "admin")
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	csrf := csrfOf(t, admin, "/admin/apps/ledger")
	if rec := admin.postForm("/admin/apps/ledger/workspaces/north/roles/remove", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}, "role": {"admin"}}); rec.Code != http.StatusFound {
		t.Fatalf("take = %d", rec.Code)
	}
	csrf = csrfOf(t, admin, "/admin/apps/ledger")
	if rec := admin.postForm("/admin/apps/ledger/workspaces/north/members/remove", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}}); rec.Code != http.StatusFound {
		t.Fatalf("remove = %d", rec.Code)
	}
	ws, err := srv.loadWorkspaces(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := ws.WorkspaceHeld(srv.appRoles.Apps["ledger"], "amy@example.com", "south", srv.now()); strings.Join(got, ",") != "admin,user" {
		t.Errorf("south's roles after north's changes: %v, want admin,user", got)
	}
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantTenant(t, "south", amy.get("/verify", roleGuard("ledger", "admin")), "south", "admin,user")
}

// A workspace ID is never used twice in an app, retired or not.
func TestRetiredIdNotReusable(t *testing.T) {
	standardOnly(t)
	srv, sender, _ := wsServer(t, nil)
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		form.Set("csrf", csrfOf(t, admin, "/admin/apps/ledger"))
		return admin.postForm(path, form)
	}
	if rec := post("/admin/apps/ledger/workspaces", url.Values{"id": {"north"}, "name": {"North"}}); rec.Code != http.StatusFound {
		t.Fatalf("create = %d", rec.Code)
	}
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	if rec := post("/admin/apps/ledger/workspaces/north/retire", url.Values{}); rec.Code != http.StatusFound {
		t.Fatalf("retire = %d", rec.Code)
	}
	rec := post("/admin/apps/ledger/workspaces", url.Values{"id": {"north"}, "name": {"North again"}})
	if rec.Code != http.StatusConflict || !strings.Contains(html.UnescapeString(rec.Body.String()), "ledger has used the ID north already") {
		t.Fatalf("re-create = %d", rec.Code)
	}
	ws, _ := srv.loadWorkspaces(context.Background())
	if len(ws.Members) != 0 {
		t.Errorf("a retired workspace kept members: %+v", ws.Members)
	}
	for _, bad := range []string{"North", "0100", "a b", "", strings.Repeat("a", 65)} {
		rec := post("/admin/apps/ledger/workspaces", url.Values{"id": {bad}, "name": {"x"}})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("ID %q: status %d, want 400", bad, rec.Code)
		}
	}
	// A workspace in an app that does not use workspaces is refused.
	form := url.Values{"csrf": {csrfOf(t, admin, "/admin/apps/caffeine")}, "id": {"north"}, "name": {"North"}}
	if rec := admin.postForm("/admin/apps/caffeine/workspaces", form); rec.Code != http.StatusBadRequest {
		t.Errorf("a workspace in caffeine: status %d, want 400", rec.Code)
	}
}

// No log line names a workspace: the refusals, the choice and the admission
// write the app and the address at most.
func TestNoTenantInLogs(t *testing.T) {
	var buf proclogtest.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	srv, sender, _ := wsServer(t, func(c *config.Config) { c.LogDecisions = true })
	srv.decisions = newDecisionLog(subjectKey(srv.cfg.SessionSecret), &buf)
	mustWorkspace(t, srv, "ledger", "wsecretnorth")
	mustWorkspace(t, srv, "ledger", "wsecretsouth")
	mustWorkspace(t, srv, "ledger", "wsecreteast")
	mustMember(t, srv, "ledger", "wsecretnorth", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "wsecretsouth", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "wsecreteast", "bob@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	amy.get("/verify", roleGuard("ledger", ""))
	choose(t, amy, "ledger", "wsecretnorth")
	amy.get("/verify", roleGuard("ledger", ""))
	amy.get("/verify", roleGuard("ledger", "admin"))
	csrf := extractCSRF(t, amy.get("/workspace?app=ledger", nil).Body.String())
	amy.postForm("/workspace", url.Values{"csrf": {csrf}, "app": {"ledger"}, "workspace": {"wsecreteast"}})
	srv.decisions.close()

	if strings.Contains(buf.String(), "wsecret") {
		t.Errorf("a log line names a workspace:\n%s", buf.String())
	}
}

// Someone whose only roles are in a workspace may sign in, as a member,
// and is admitted there.
func TestWorkspaceMemberMaySignIn(t *testing.T) {
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustMember(t, srv, "ledger", "north", "jo@partner.org", time.Time{}, "user")
	jo := newClient(t, srv.Handler())
	loginAs(t, jo, sender, "jo@partner.org", nil)
	wantTenant(t, "a member from outside", jo.get("/verify", roleGuard("ledger", "")), "north", "user")
	// A membership with no role is no reason to sign in.
	mustMember(t, srv, "ledger", "north", "kim@partner.org", time.Time{})
	if srv.mayHoldRoleNow(context.Background(), "kim@partner.org", false) {
		t.Error("a membership with no role lets an address sign in")
	}
}

// A domain group's grant in a @tenant app makes nobody staff.
func TestTenantAppGrantMakesNobodyStaff(t *testing.T) {
	srv, _, _ := wsServer(t, nil)
	mustDomainGroup(t, srv, "partners", "partner.org")
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "user", Kind: store.AssignDomainGroup, Ref: "partners"})
	if srv.known(context.Background(), "jo@partner.org") {
		t.Error("a domain group holding a @tenant app's role made its domain staff")
	}
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "partners"})
	if !srv.known(context.Background(), "jo@partner.org") {
		t.Error("a domain group holding an app-wide role did not make its domain staff")
	}
}

// The access review's clock runs for each (workspace, role, person): use of
// one workspace keeps no role in another.
func TestWorkspaceReviewClockPerWorkspace(t *testing.T) {
	srv, sender, clk := wsServer(t, func(c *config.Config) {
		c.AccessReviewUnused = 180 * 24 * time.Hour
		c.AccessReviewNotice = 14 * 24 * time.Hour
	})
	srv.reviewSince = clk.Now().Add(-time.Hour)
	mustWorkspace(t, srv, "ledger", "north")
	mustWorkspace(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	ctx := context.Background()
	// Amy works in north every month; south goes unused.
	for i := 0; i < 7; i++ {
		clk.add(30 * 24 * time.Hour)
		if err := srv.store.RecordWorkspaceUse(ctx, "ledger", "north", "amy@example.com", clk.Now()); err != nil {
			t.Fatal(err)
		}
		// The role data is read just before the run, at the same moment, so
		// only the run's own drop of the cache shows its removal at once.
		srv.roleData(ctx)
		srv.runAccessReview(ctx)
	}
	if got := srv.roleData(ctx).ws.WorkspaceHeld(srv.appRoles.Apps["ledger"], "amy@example.com", "south", clk.Now()); len(got) != 0 {
		t.Errorf("the role data still holds south's removed role: %v", got)
	}
	ws, err := srv.loadWorkspaces(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a := srv.appRoles.Apps["ledger"]
	if got := ws.WorkspaceHeld(a, "amy@example.com", "north", clk.Now()); len(got) != 1 {
		t.Errorf("north's role, used monthly, was removed: %v", got)
	}
	if got := ws.WorkspaceHeld(a, "amy@example.com", "south", clk.Now()); len(got) != 0 {
		t.Errorf("south's role, unused for 210 days, was kept: %v", got)
	}
	notices, _ := srv.store.ListWorkspaceNotices(ctx)
	if len(notices) != 1 || notices[0].Workspace != "south" {
		t.Errorf("notices %+v, want one for south", notices)
	}
}

// The Apps page does not call a @tenant app closed for having no app-wide
// holder, and points out an app-wide grant left in one.
func TestTenantAppAttentionLines(t *testing.T) {
	srv, _, _ := wsServer(t, nil)
	ctx := context.Background()
	w, err := srv.loadRolesWorld(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range closedAppLines(w) {
		if l.Name == "ledger" || l.Name == "atlas" {
			t.Errorf("a @tenant app is called closed: %+v", l)
		}
	}
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	if w, err = srv.loadRolesWorld(ctx); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range leftoverLines(w) {
		if l.Name == "ledger" && l.After == msgWsLeftLine {
			found = true
		}
	}
	if !found {
		t.Error("no attention line for ledger's app-wide grant")
	}
}

// A workspace role must be one the app declares; anything else is refused
// and nothing is given.
func TestWorkspaceRoleMustBeDeclared(t *testing.T) {
	standardOnly(t)
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{})
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	for _, role := range []string{"owner", "", "user\x00admin"} {
		form := url.Values{"csrf": {csrfOf(t, admin, "/admin/apps/ledger")}, "email": {"amy@example.com"}, "role": {role}}
		if rec := admin.postForm("/admin/apps/ledger/workspaces/north/roles", form); rec.Code != http.StatusBadRequest {
			t.Errorf("role %q: status %d, want 400", role, rec.Code)
		}
	}
	rs, err := srv.store.ListWorkspaceRoles(context.Background())
	if err != nil || len(rs) != 0 {
		t.Fatalf("roles %+v (%v), want none", rs, err)
	}
}
