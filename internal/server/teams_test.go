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

// teamAppRoles adds two @team apps to the test manifest: ledger, with a User
// and an Administrator role and an admin area, and atlas, with a User role
// only. caffeine and the others stay app-wide.
const teamAppRoles = testAppRoles +
	"ledger\tuser\tUser\tledger.{$DOMAIN}\n" +
	"ledger\tadmin\tAdministrator\tledger.{$DOMAIN}\n" +
	"@team\tledger\n" +
	"@path\tledger\t/admin/*\tadmin\n" +
	"@path\tledger\t*\tuser\n" +
	"atlas\tuser\tUser\tatlas.{$DOMAIN}\n" +
	"@team\tatlas\n"

// teamServer is the roles test server with the manifest above, NETWORK_RANGES
// rdh=10.0.0.0/8 (the test client's own network), both signers, a second
// administrator, and a clock the test can move. Teams are the standard
// build's: a demonstration build signs its persona's team instead (G94),
// so these tests run in the standard build alone.
func teamServer(t *testing.T, adjust func(*config.Config)) (*Server, *captureSender, *teamClock) {
	t.Helper()
	standardOnly(t)
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(teamAppRoles), 0o600); err != nil {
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
	clk := &teamClock{now: time.Now().Truncate(time.Second)}
	srv.now = clk.Now
	return srv, sender, clk
}

type teamClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *teamClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *teamClock) add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func mustTeam(t *testing.T, srv *Server, app, id string) {
	t.Helper()
	if err := srv.store.CreateTeam(context.Background(), store.Team{App: app, ID: id, Name: "The " + id + " team", CreatedAt: srv.now()},
		store.AdminEvent{Actor: "test", Action: store.AdminActionTeamCreate, CreatedAt: srv.now()}); err != nil {
		t.Fatalf("team %s/%s: %v", app, id, err)
	}
	srv.forgetRoles()
}

func mustMember(t *testing.T, srv *Server, app, team, email string, until time.Time, roles ...string) {
	t.Helper()
	ctx := context.Background()
	ev := store.AdminEvent{Actor: "test", Action: store.AdminActionTeamMemberAdd, CreatedAt: srv.now()}
	if err := srv.store.PutTeamMember(ctx, store.TeamMember{App: app, Team: team, Email: email, Until: until, CreatedAt: srv.now()}, ev); err != nil {
		t.Fatalf("member %s in %s/%s: %v", email, app, team, err)
	}
	for _, r := range roles {
		if err := srv.store.GiveTeamRole(ctx, store.TeamRole{App: app, Team: team, Email: email, Role: r, CreatedAt: srv.now()}, ev); err != nil {
			t.Fatalf("role %s for %s in %s/%s: %v", r, email, app, team, err)
		}
	}
	srv.forgetRoles()
}

// noteTeam is the team both notes of an admitted answer carry, and
// whether they carry one; the two notes must agree.
func noteTeam(t *testing.T, what string, rec *httptest.ResponseRecorder) (string, bool) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d (%s), want 200", what, rec.Code, rec.Header().Get("Location"))
	}
	var got []string
	for _, h := range []string{"Remote-Assertion", "Remote-Assertion-ML-DSA-87"} {
		v, ok := noteKeys(t, what, rec.Result().Header.Get(h))["team"]
		if !ok {
			got = append(got, "")
			continue
		}
		got = append(got, string(v))
	}
	if got[0] != got[1] {
		t.Fatalf("%s: the notes disagree on the team: %q and %q", what, got[0], got[1])
	}
	if v := rec.Result().Header.Values("Remote-Team"); len(v) != 0 {
		t.Errorf("%s: the answer sends Remote-Team %q", what, v)
	}
	if got[0] == "" {
		return "", false
	}
	return strings.Trim(got[0], `"`), true
}

func wantTeam(t *testing.T, what string, rec *httptest.ResponseRecorder, team, roles string) {
	t.Helper()
	got, ok := noteTeam(t, what, rec)
	if !ok || got != team {
		t.Errorf("%s: team %q (present %v), want %q", what, got, ok, team)
	}
	if r := rec.Header().Get("Remote-Roles"); r != roles {
		t.Errorf("%s: roles %q, want %q", what, r, roles)
	}
}

func wantTeamDenied(t *testing.T, what string, rec *httptest.ResponseRecorder) {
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
	if rec.Code != http.StatusFound || !strings.HasPrefix(loc, "https://auth.example.com/team?") || !strings.Contains(loc, "app="+app) {
		t.Fatalf("%s: status %d to %q, want the choice page for %s", what, rec.Code, loc, app)
	}
	if v := rec.Result().Header.Get("Remote-Assertion"); v != "" {
		t.Errorf("%s: the choice page's redirect carries a note", what)
	}
}

// choose opens the choice page for app and posts the choice of team with its
// form token.
func choose(t *testing.T, c *client, app, team string) *httptest.ResponseRecorder {
	t.Helper()
	page := c.get("/team?app="+app+"&rd="+url.QueryEscape("https://"+app+".example.com/x"), nil)
	if page.Code != http.StatusOK {
		t.Fatalf("choice page = %d", page.Code)
	}
	return c.postForm("/team", url.Values{"csrf": {extractCSRF(t, page.Body.String())}, "app": {app}, "team": {team},
		"rd": {"https://" + app + ".example.com/x"}})
}

// The team comes only from a membership: no header, query, cookie or form
// sets or changes it, a non-member is refused whatever they send, and a
// member's team is their own team whatever they send.
func TestTeamComesOnlyFromMembership(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")

	forged := roleGuard("ledger", "")
	for _, h := range []string{"Remote-Team", "X-Remote-Team", "Team", "X-Auth-Team", "Remote_Team"} {
		forged[h] = "south"
	}
	forged["X-Forwarded-Uri"] = "/?team=south&team=south"

	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	amy.cookies["team"] = &http.Cookie{Name: "team", Value: "south"}
	amy.cookies["team"] = &http.Cookie{Name: "team", Value: "south"}
	wantTeam(t, "a member with forged headers, query and cookies", amy.get("/verify?team=south", forged), "north", "user")

	bob := newClient(t, srv.Handler())
	loginAs(t, bob, sender, "bob@example.com", nil)
	bob.cookies["team"] = &http.Cookie{Name: "team", Value: "north"}
	f2 := roleGuard("ledger", "")
	f2["Remote-Team"] = "north"
	wantTeamDenied(t, "a non-member with a forged team", bob.get("/verify?team=north", f2))
}

// A member of two teams of an app chooses one; while it is chosen the
// note carries its team and its roles alone, never the other's.
func TestMemberOfTwoNeverGetsTheOthersRoles(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user", "admin")

	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantChoice(t, "before a choice", amy.get("/verify", roleGuard("ledger", "")), "ledger")

	if rec := choose(t, amy, "ledger", "north"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "https://ledger.example.com/x" {
		t.Fatalf("choosing north = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	wantTeam(t, "north chosen", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	wantTeamDenied(t, "north chosen, at south's administrator role", amy.get("/verify", roleGuard("ledger", "admin")))

	// Switching to south changes the next note, team and roles together.
	choose(t, amy, "ledger", "south")
	wantTeam(t, "south chosen", amy.get("/verify", roleGuard("ledger", "admin")), "south", "admin,user")
	choose(t, amy, "ledger", "north")
	wantTeam(t, "back to north", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
}

// A move between teams (an administrator takes one membership and
// gives another) changes the very next note.
func TestMoveBetweenTeamsChangesTheNextNote(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantTeam(t, "in north", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	if err := srv.store.RemoveTeamMember(context.Background(), "ledger", "north", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user", "admin")
	wantTeam(t, "moved to south", amy.get("/verify", roleGuard("ledger", "")), "south", "admin,user")
}

// A forged choice is refused and changes nothing: a team the person is
// not a member of, one of another app with the same ID, a retired one, and
// one of an app that does not use teams.
func TestForgedChoiceIsRefused(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "ledger", "south")
	mustTeam(t, srv, "ledger", "east")
	mustTeam(t, srv, "atlas", "west")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "atlas", "west", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "east", "bob@example.com", time.Time{}, "user")

	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	page := amy.get("/team?app=ledger", nil)
	csrf := extractCSRF(t, page.Body.String())
	for _, tc := range []struct{ what, app, team string }{
		{"a team held by someone else", "ledger", "east"},
		{"another app's team", "ledger", "west"},
		{"a team that does not exist", "ledger", "nowhere"},
		{"an app that does not use teams", "caffeine", "north"},
	} {
		rec := amy.postForm("/team", url.Values{"csrf": {csrf}, "app": {tc.app}, "team": {tc.team}})
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want a refusal", tc.what, rec.Code)
		}
		if got, err := srv.store.TeamChoice(context.Background(), sessionOf(t, srv, amy).SID, tc.app); err != nil || got != "" {
			t.Errorf("%s: the choice %q was stored (%v)", tc.what, got, err)
		}
	}
	wantChoice(t, "after the forged choices", amy.get("/verify", roleGuard("ledger", "")), "ledger")

	// A choice stored for a team the person does not hold (written to
	// the store directly, as a forged or stale row would be) is not taken
	// up, and is forgotten.
	sid := sessionOf(t, srv, amy).SID
	if err := srv.store.SetTeamChoice(context.Background(), sid, "ledger", "east"); err != nil {
		t.Fatal(err)
	}
	wantChoice(t, "with a stored choice of another's team", amy.get("/verify", roleGuard("ledger", "")), "ledger")
	if got, _ := srv.store.TeamChoice(context.Background(), sid, "ledger"); got != "" {
		t.Errorf("the stale choice %q was kept", got)
	}
	if page := html.UnescapeString(amy.get("/team?app=ledger", nil).Body.String()); strings.Contains(page, "The east team") || strings.Contains(page, "The west team") {
		t.Error("the choice page names a team the person is not a member of in this app")
	}
}

// A switch is a same-origin post with the form token: one without the
// token, with another session's token, or from another origin is refused
// and changes nothing.
func TestSwitchNeedsTheFormToken(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	choose(t, amy, "ledger", "north")
	sid := sessionOf(t, srv, amy).SID

	if rec := amy.postForm("/team", url.Values{"app": {"ledger"}, "team": {"south"}}); rec.Code != http.StatusForbidden {
		t.Errorf("without a token: status %d, want 403", rec.Code)
	}
	mustMember(t, srv, "ledger", "north", "bob@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "bob@example.com", time.Time{}, "user")
	bob := newClient(t, srv.Handler())
	loginAs(t, bob, sender, "bob@example.com", nil)
	bobToken := extractCSRF(t, bob.get("/team?app=ledger", nil).Body.String())
	if rec := amy.postForm("/team", url.Values{"csrf": {bobToken}, "app": {"ledger"}, "team": {"south"}}); rec.Code != http.StatusForbidden {
		t.Errorf("with another session's token: status %d, want 403", rec.Code)
	}
	token := extractCSRF(t, amy.get("/team?app=ledger", nil).Body.String())
	cross := amy.postWith("/team", url.Values{"csrf": {token}, "app": {"ledger"}, "team": {"south"}},
		map[string]string{"Origin": "https://caffeine.example.com", "Sec-Fetch-Site": "same-site"})
	if cross.Code != http.StatusForbidden {
		t.Errorf("from another origin: status %d, want 403", cross.Code)
	}
	if got, _ := srv.store.TeamChoice(context.Background(), sid, "ledger"); got != "north" {
		t.Errorf("the choice is %q after refused switches, want north", got)
	}
	wantTeam(t, "after the refused switches", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
}

// The choice is checked against the memberships at every request: once it
// is gone, the team is dropped, and the choice page is shown again (or the
// one membership left is used).
func TestChoiceIsCheckedAtEveryRequest(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	for _, team := range []string{"north", "south", "east"} {
		mustTeam(t, srv, "ledger", team)
		mustMember(t, srv, "ledger", team, "amy@example.com", time.Time{}, "user")
	}
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	choose(t, amy, "ledger", "north")
	wantTeam(t, "north chosen", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	if err := srv.store.RemoveTeamMember(context.Background(), "ledger", "north", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	wantChoice(t, "north gone, two left", amy.get("/verify", roleGuard("ledger", "")), "ledger")
	if err := srv.store.RemoveTeamMember(context.Background(), "ledger", "south", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	wantTeam(t, "one left", amy.get("/verify", roleGuard("ledger", "")), "east", "user")
	// Re-adding north does not revive the forgotten choice.
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	wantChoice(t, "north given back", amy.get("/verify", roleGuard("ledger", "")), "ledger")
}

// Someone with no membership in a @team app is refused with the denied
// page, whatever app-wide grant they hold; a membership with no role admits
// nothing either.
func TestNoMembershipIsRefused(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustDomainGroup(t, srv, "staff", "example.com")
	// App-wide grants written to the store directly, as a row from before
	// @team would be.
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "admin", Kind: store.AssignPerson, Ref: "amy@example.com", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "user", Kind: store.AssignGuests})
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantTeamDenied(t, "app-wide grants, no membership", amy.get("/verify", roleGuard("ledger", "")))
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{})
	wantTeamDenied(t, "a membership with no role", amy.get("/verify", roleGuard("ledger", "")))
	if err := srv.store.GiveTeamRole(context.Background(), store.TeamRole{App: "ledger", Team: "north", Email: "amy@example.com", Role: "user", CreatedAt: srv.now()}, store.AdminEvent{Actor: "t", Action: "x", CreatedAt: srv.now()}); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	wantTeamDenied(t, "the User role in the team, at an Administrator path", amy.get("/verify", roleGuard("ledger", "admin")))
	wantTeam(t, "the User role in the team", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
}

// An app without a @team line is never sent a team, while one with it
// is: the same person, signed in once, at both.
func TestAppWithoutTeamLineGetsNone(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	// A team row naming caffeine, as an app that has lost its @team
	// line would keep.
	mustTeam(t, srv, "caffeine", "north")
	mustMember(t, srv, "caffeine", "north", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	if _, ok := noteTeam(t, "caffeine", amy.get("/verify", roleGuard("caffeine", ""))); ok {
		t.Error("an app without @team was sent a team")
	}
	wantTeam(t, "ledger", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	var logs []string
	srv.warnTeams(context.Background(), func(f string, a ...any) { logs = append(logs, f) })
	if len(logs) != 1 || !strings.Contains(logs[0], "does not declare @team") {
		t.Errorf("start-up warnings %q, want one about caffeine's kept teams", logs)
	}
}

// A team is only ever signed for its own app: a team ID shared by
// two apps is two teams, and a membership of one gives nothing in the
// other.
func TestTeamNeverSignedForAnotherApp(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "atlas", "north")
	mustTeam(t, srv, "atlas", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user", "admin")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	rec := amy.get("/verify", roleGuard("ledger", ""))
	wantTeam(t, "ledger", rec, "north", "admin,user")
	if aud := string(noteKeys(t, "ledger", rec.Result().Header.Get("Remote-Assertion"))["aud"]); aud != `"ledger"` {
		t.Errorf("the note's aud is %s, want ledger", aud)
	}
	wantTeamDenied(t, "atlas, with ledger's north", amy.get("/verify", roleGuard("atlas", "")))
	mustMember(t, srv, "atlas", "south", "amy@example.com", time.Time{}, "user")
	rec = amy.get("/verify", roleGuard("atlas", ""))
	wantTeam(t, "atlas", rec, "south", "user")
	if aud := string(noteKeys(t, "atlas", rec.Result().Header.Get("Remote-Assertion"))["aud"]); aud != `"atlas"` {
		t.Errorf("the note's aud is %s, want atlas", aud)
	}
}

// Two apps, two teams, one person: each app's note carries its own team
// and roles, through the note cache, in either order.
func TestNoteCacheTwoAppsTwoTeams(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "atlas", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "atlas", "south", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	for i := 0; i < 3; i++ {
		wantTeam(t, "ledger", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
		wantTeam(t, "atlas", amy.get("/verify", roleGuard("atlas", "")), "south", "user")
	}
}

// Removing a member ends their team at their next request; the end of a
// membership ends it within the role cache's 15 seconds.
func TestRemovedMemberLosesTeamAtNextRequest(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantTeam(t, "a member", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	csrf := csrfOf(t, admin, "/admin/apps/ledger")
	if rec := admin.postForm("/admin/apps/ledger/teams/north/members/remove", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}}); rec.Code != http.StatusFound {
		t.Fatalf("remove = %d", rec.Code)
	}
	wantTeamDenied(t, "at the next request", amy.get("/verify", roleGuard("ledger", "")))
}

func TestUntilEndsTeamWithin15s(t *testing.T) {
	srv, sender, clk := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	until := clk.Now().Add(10 * time.Minute)
	mustMember(t, srv, "ledger", "north", "amy@example.com", until, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantTeam(t, "before the end", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	clk.add(10*time.Minute + roleCacheTTL)
	wantTeamDenied(t, "15 seconds after the end", amy.get("/verify", roleGuard("ledger", "")))
}

// Cards, network readers and the deploy check never get a team, nor are
// they admitted to a @team app by an app-wide grant.
func TestCardAndNetworkGetNoTeam(t *testing.T) {
	srv, _, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	anon := newClient(t, srv.Handler())
	if rec := anon.get("/verify", roleGuard("ledger", "")); rec.Code == http.StatusOK {
		t.Errorf("a network reader was admitted to a @team app")
	}
	if _, ok := noteTeam(t, "a network reader elsewhere", anon.get("/verify", roleGuard("caffeine", ""))); ok {
		t.Error("a network reader was sent a team")
	}
	// A card for the @team app, written to the store directly: the app
	// offers no card page, so its scan grants nothing.
	token := mintCardAs(t, srv, "Ward 4", "ledger", "user")
	card := newClient(t, srv.Handler())
	card.scan(token)
	if rec := card.get("/verify", roleGuard("ledger", "")); rec.Code == http.StatusOK {
		t.Errorf("a card was admitted to a @team app")
	}
	smoke := smokeClient(t, srv, mintSmoke(t, srv))
	if rec := smoke.get("/verify", roleGuard("ledger", "")); rec.Code == http.StatusOK {
		t.Errorf("the deploy check was admitted to a @team app")
	}
}

// A team change needs the admin step: without it the post changes
// nothing.
func TestTeamChangeNeedsAdminStep(t *testing.T) {
	srv, sender, _ := teamServer(t, func(c *config.Config) { c.TOTPEnabled = true })
	provisionTOTP(t, srv, "admin@example.com")
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	// The step is asked before the form token is read, so any token does.
	rec := admin.postForm("/admin/apps/ledger/teams", url.Values{"csrf": {"x"}, "id": {"north"}, "name": {"North"}})

	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/totp") {
		t.Fatalf("a change without the step = %d to %q, want the step", rec.Code, rec.Header().Get("Location"))
	}
	spaces, err := srv.store.ListTeams(context.Background())
	if err != nil || len(spaces) != 0 {
		t.Fatalf("teams %+v (%v), want none", spaces, err)
	}
}

// Each team change is recorded in the admin audit and emailed to the
// other administrators, and none names a team in the email subject.
func TestTeamChangeIsAuditedAndEmailed(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	post := func(path string, form url.Values) {
		t.Helper()
		form.Set("csrf", csrfOf(t, admin, "/admin/apps/ledger"))
		if rec := admin.postForm(path, form); rec.Code != http.StatusFound {
			t.Fatalf("%s = %d: %s", path, rec.Code, rec.Body.String())
		}
	}
	post("/admin/apps/ledger/teams", url.Values{"id": {"north"}, "name": {"North ward"}})
	post("/admin/apps/ledger/teams/north/members", url.Values{"email": {"amy@example.com"}})
	post("/admin/apps/ledger/teams/north/roles", url.Values{"email": {"amy@example.com"}, "role": {"admin"}})
	post("/admin/apps/ledger/teams/north/roles/remove", url.Values{"email": {"amy@example.com"}, "role": {"admin"}})
	post("/admin/apps/ledger/teams/north/members/remove", url.Values{"email": {"amy@example.com"}})
	post("/admin/apps/ledger/teams/north/retire", url.Values{})
	events, err := srv.store.ListAdminEvents(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{store.AdminActionTeamCreate: false, store.AdminActionTeamMemberAdd: false, store.AdminActionTeamRoleGive: false,
		store.AdminActionTeamRoleTake: false, store.AdminActionTeamMemberRemove: false, store.AdminActionTeamRetire: false}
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
		if m.Subject == "Teams in ledger have changed" {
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

// The manifest cannot make anyone a member or give a team role: an
// unknown keyword naming a team is skipped, and a @team app's card
// lines are skipped wherever they stand.
func TestManifestCannotGrantMembership(t *testing.T) {
	// Standard build only: the demonstration build refuses teams and @team apps.
	standardOnly(t)
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	m := teamAppRoles +
		"@member\tledger\tnorth\tamy@example.com\n" +
		"@team\tledger\tnorth\n" +
		"ledger\temergency\tEmergency\tledger.{$DOMAIN}\n" +
		"@card-role\tledger\temergency\n" +
		"@card-page\tledger\t/\tHome\n"
	if err := os.WriteFile(path, []byte(m), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, sender := testServerWith(t, func(c *config.Config) { c.AppRolesFile = path })
	a := srv.appRoles.Apps["ledger"]
	if !a.Team || len(a.CardRoles) != 0 || len(a.CardPages) != 0 {
		t.Fatalf("ledger: team %v, card roles %v, card pages %v", a.Team, a.CardRoles, a.CardPages)
	}
	team, err := srv.loadTeams(context.Background())
	if err != nil || len(team.Spaces)+len(team.Members)+len(team.Roles) != 0 {
		t.Fatalf("the manifest made team rows: %+v (%v)", team, err)
	}
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	if rec := amy.get("/verify", roleGuard("ledger", "")); rec.Code == http.StatusOK {
		t.Error("the manifest's lines admitted someone")
	}
}

// An app-wide grant in a @team app is refused, and the refusal is shown:
// a person, a list, a domain group, a network or guests on the app's page,
// and an invitation.
func TestAppWideGrantRefusedInTeamApp(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustDomainGroup(t, srv, "staff", "example.com")
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	want := "ledger uses teams, so a role in it can be given only to a member of a team. Nothing has been changed."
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
			t.Errorf("giveRefusal for %s = %q, want the team refusal", kind.kind, msg)
		}
	}
	if _, _, ok := srv.inviteRole("ledger:user"); ok {
		t.Error("an invitation to a @team app's role was accepted")
	}
	if _, _, ok := srv.inviteRole("caffeine:user"); !ok {
		t.Error("an invitation to an app-wide role was refused")
	}
	// The page shows the Teams section and no app-wide holders.
	page := html.UnescapeString(admin.get("/admin/apps/ledger", nil).Body.String())
	wantIn(t, page, "the app page", msgTeamAdminHeading, "Each team is a separate account in ledger. A person holds a role only in the team where it is given.")
	wantOut(t, page, "the app page", "People given a role directly")
}

// Taking a role in one team leaves the same person's role in another
// team of the app as it was.
func TestRemovingRoleInOneTeamLeavesTheOther(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user", "admin")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user", "admin")
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	csrf := csrfOf(t, admin, "/admin/apps/ledger")
	if rec := admin.postForm("/admin/apps/ledger/teams/north/roles/remove", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}, "role": {"admin"}}); rec.Code != http.StatusFound {
		t.Fatalf("take = %d", rec.Code)
	}
	csrf = csrfOf(t, admin, "/admin/apps/ledger")
	if rec := admin.postForm("/admin/apps/ledger/teams/north/members/remove", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}}); rec.Code != http.StatusFound {
		t.Fatalf("remove = %d", rec.Code)
	}
	team, err := srv.loadTeams(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := team.TeamHeld(srv.appRoles.Apps["ledger"], "amy@example.com", "south", srv.now()); strings.Join(got, ",") != "admin,user" {
		t.Errorf("south's roles after north's changes: %v, want admin,user", got)
	}
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	wantTeam(t, "south", amy.get("/verify", roleGuard("ledger", "admin")), "south", "admin,user")
}

// A team ID is never used twice in an app, retired or not.
func TestRetiredIdNotReusable(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		form.Set("csrf", csrfOf(t, admin, "/admin/apps/ledger"))
		return admin.postForm(path, form)
	}
	if rec := post("/admin/apps/ledger/teams", url.Values{"id": {"north"}, "name": {"North"}}); rec.Code != http.StatusFound {
		t.Fatalf("create = %d", rec.Code)
	}
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	if rec := post("/admin/apps/ledger/teams/north/retire", url.Values{}); rec.Code != http.StatusFound {
		t.Fatalf("retire = %d", rec.Code)
	}
	rec := post("/admin/apps/ledger/teams", url.Values{"id": {"north"}, "name": {"North again"}})
	if rec.Code != http.StatusConflict || !strings.Contains(html.UnescapeString(rec.Body.String()), "ledger has used the ID north already") {
		t.Fatalf("re-create = %d", rec.Code)
	}
	team, _ := srv.loadTeams(context.Background())
	if len(team.Members) != 0 {
		t.Errorf("a retired team kept members: %+v", team.Members)
	}
	for _, bad := range []string{"North", "0100", "a b", "", strings.Repeat("a", 65)} {
		rec := post("/admin/apps/ledger/teams", url.Values{"id": {bad}, "name": {"x"}})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("ID %q: status %d, want 400", bad, rec.Code)
		}
	}
	// A team in an app that does not use teams is refused.
	form := url.Values{"csrf": {csrfOf(t, admin, "/admin/apps/caffeine")}, "id": {"north"}, "name": {"North"}}
	if rec := admin.postForm("/admin/apps/caffeine/teams", form); rec.Code != http.StatusBadRequest {
		t.Errorf("a team in caffeine: status %d, want 400", rec.Code)
	}
}

// No log line names a team: the refusals, the choice and the admission
// write the app and the address at most.
func TestNoTeamInLogs(t *testing.T) {
	var buf proclogtest.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	srv, sender, _ := teamServer(t, func(c *config.Config) { c.LogDecisions = true })
	srv.decisions = newDecisionLog(subjectKey(srv.cfg.SessionSecret), &buf)
	mustTeam(t, srv, "ledger", "wsecretnorth")
	mustTeam(t, srv, "ledger", "wsecretsouth")
	mustTeam(t, srv, "ledger", "wsecreteast")
	mustMember(t, srv, "ledger", "wsecretnorth", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "wsecretsouth", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "wsecreteast", "bob@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	amy.get("/verify", roleGuard("ledger", ""))
	choose(t, amy, "ledger", "wsecretnorth")
	amy.get("/verify", roleGuard("ledger", ""))
	amy.get("/verify", roleGuard("ledger", "admin"))
	csrf := extractCSRF(t, amy.get("/team?app=ledger", nil).Body.String())
	amy.postForm("/team", url.Values{"csrf": {csrf}, "app": {"ledger"}, "team": {"wsecreteast"}})
	srv.decisions.close()

	if strings.Contains(buf.String(), "wsecret") {
		t.Errorf("a log line names a team:\n%s", buf.String())
	}
}

// Someone whose only roles are in a team may sign in, as a member,
// and is admitted there.
func TestTeamMemberMaySignIn(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustMember(t, srv, "ledger", "north", "jo@partner.org", time.Time{}, "user")
	jo := newClient(t, srv.Handler())
	loginAs(t, jo, sender, "jo@partner.org", nil)
	wantTeam(t, "a member from outside", jo.get("/verify", roleGuard("ledger", "")), "north", "user")
	// A membership with no role is no reason to sign in.
	mustMember(t, srv, "ledger", "north", "kim@partner.org", time.Time{})
	if srv.mayHoldRoleNow(context.Background(), "kim@partner.org", false) {
		t.Error("a membership with no role lets an address sign in")
	}
}

// A domain group's grant in a @team app makes nobody staff.
func TestTeamAppGrantMakesNobodyStaff(t *testing.T) {
	srv, _, _ := teamServer(t, nil)
	mustDomainGroup(t, srv, "partners", "partner.org")
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "user", Kind: store.AssignDomainGroup, Ref: "partners"})
	if srv.known(context.Background(), "jo@partner.org") {
		t.Error("a domain group holding a @team app's role made its domain staff")
	}
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "partners"})
	if !srv.known(context.Background(), "jo@partner.org") {
		t.Error("a domain group holding an app-wide role did not make its domain staff")
	}
}

// The access review's clock runs for each (team, role, person): use of
// one team keeps no role in another.
func TestTeamReviewClockPerTeam(t *testing.T) {
	srv, sender, clk := teamServer(t, func(c *config.Config) {
		c.AccessReviewUnused = 180 * 24 * time.Hour
		c.AccessReviewNotice = 14 * 24 * time.Hour
	})
	srv.reviewSince = clk.Now().Add(-time.Hour)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	ctx := context.Background()
	// Amy works in north every month; south goes unused.
	for i := 0; i < 7; i++ {
		clk.add(30 * 24 * time.Hour)
		if err := srv.store.RecordTeamUse(ctx, "ledger", "north", "amy@example.com", clk.Now()); err != nil {
			t.Fatal(err)
		}
		// The role data is read just before the run, at the same moment, so
		// only the run's own drop of the cache shows its removal at once.
		srv.roleData(ctx)
		srv.runAccessReview(ctx)
	}
	if got := srv.roleData(ctx).team.TeamHeld(srv.appRoles.Apps["ledger"], "amy@example.com", "south", clk.Now()); len(got) != 0 {
		t.Errorf("the role data still holds south's removed role: %v", got)
	}
	team, err := srv.loadTeams(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a := srv.appRoles.Apps["ledger"]
	if got := team.TeamHeld(a, "amy@example.com", "north", clk.Now()); len(got) != 1 {
		t.Errorf("north's role, used monthly, was removed: %v", got)
	}
	if got := team.TeamHeld(a, "amy@example.com", "south", clk.Now()); len(got) != 0 {
		t.Errorf("south's role, unused for 210 days, was kept: %v", got)
	}
	notices, _ := srv.store.ListTeamNotices(ctx)
	if len(notices) != 1 || notices[0].Team != "south" {
		t.Errorf("notices %+v, want one for south", notices)
	}
}

// The Apps page does not call a @team app closed for having no app-wide
// holder, and points out an app-wide grant left in one.
func TestTeamAppAttentionLines(t *testing.T) {
	srv, _, _ := teamServer(t, nil)
	ctx := context.Background()
	w, err := srv.loadRolesWorld(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range closedAppLines(w) {
		if l.Name == "ledger" || l.Name == "atlas" {
			t.Errorf("a @team app is called closed: %+v", l)
		}
	}
	mustAssign(t, srv, store.RoleAssignment{App: "ledger", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	if w, err = srv.loadRolesWorld(ctx); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range leftoverLines(w) {
		if l.Name == "ledger" && l.After == msgTeamLeftLine {
			found = true
		}
	}
	if !found {
		t.Error("no attention line for ledger's app-wide grant")
	}
}

// A team role must be one the app declares; anything else is refused
// and nothing is given.
func TestTeamRoleMustBeDeclared(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{})
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	for _, role := range []string{"owner", "", "user\x00admin"} {
		form := url.Values{"csrf": {csrfOf(t, admin, "/admin/apps/ledger")}, "email": {"amy@example.com"}, "role": {role}}
		if rec := admin.postForm("/admin/apps/ledger/teams/north/roles", form); rec.Code != http.StatusBadRequest {
			t.Errorf("role %q: status %d, want 400", role, rec.Code)
		}
	}
	rs, err := srv.store.ListTeamRoles(context.Background())
	if err != nil || len(rs) != 0 {
		t.Fatalf("roles %+v (%v), want none", rs, err)
	}
}
