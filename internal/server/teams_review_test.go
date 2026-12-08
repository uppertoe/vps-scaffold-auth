package server

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/otp"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// After a choice, the page returns only to an address on the app's own
// hosts; any other address, a sibling app's included, returns to the app.
func TestChoiceReturnsOnlyToTheApp(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	for rd, want := range map[string]string{
		"https://ledger.example.com/reports":   "https://ledger.example.com/reports",
		"https://caffeine.example.com/steal":   "https://ledger.example.com/",
		"https://evil.example.net/":            "https://ledger.example.com/",
		"//caffeine.example.com/":              "https://ledger.example.com/",
		"https://ledger.example.com.evil.net/": "https://ledger.example.com/",
	} {
		csrf := extractCSRF(t, amy.get("/team?app=ledger", nil).Body.String())
		rec := amy.postForm("/team", url.Values{"csrf": {csrf}, "app": {"ledger"}, "team": {"north"}, "rd": {rd}})
		if got := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || got != want {
			t.Errorf("rd %s: %d to %q, want %q", rd, rec.Code, got, want)
		}
	}
}

// Only a person's own sign-in may choose a team: the deploy check's
// session is sent to sign in, and nothing is stored.
func TestOnlyAPersonChoosesATeam(t *testing.T) {
	srv, _, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	smoke := smokeClient(t, srv, mintSmoke(t, srv))
	rec := smoke.postForm("/team", url.Values{"csrf": {"x"}, "app": {"ledger"}, "team": {"north"}})
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login") {
		t.Errorf("the deploy check's choice = %d to %q, want sign-in", rec.Code, rec.Header().Get("Location"))
	}
	if rec := smoke.get("/team?app=ledger", nil); rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login") {
		t.Errorf("the deploy check's choice page = %d, want sign-in", rec.Code)
	}

	// A break-glass card's session, which the gateway reads as a session,
	// is sent to sign in before its form token is looked at.
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(teamAppRoles+"@path\tcaffeine\t*\tuser\n@card-page\tcaffeine\t/\tHome\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv2, _ := testServerWith(t, func(c *config.Config) { c.AppRolesFile = path })
	card := newClient(t, srv2.Handler())
	card.scan(mintCardAs(t, srv2, "Ward 4", "caffeine", "user"))
	if id := sessionOf(t, srv2, card); id == nil || id.Kind != session.KindBreakGlass {
		t.Fatal("the card's scan started no card session")
	}
	rec = card.postForm("/team", url.Values{"csrf": {"x"}, "app": {"ledger"}, "team": {"north"}})
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login") {
		t.Errorf("a card's choice = %d to %q, want sign-in", rec.Code, rec.Header().Get("Location"))
	}
}

// An invitation to a @team app's role, accepted at its code step, gives
// no app-wide role.
func TestTeamInvitationIsNotAccepted(t *testing.T) {
	srv, _, clk := teamServer(t, nil)
	now := clk.Now()
	ids, err := srv.store.CreateInvitations(context.Background(), []store.Invitation{
		{Email: "jo@partner.org", App: "ledger", Role: "user", TokenHash: otp.Hash("ledger-accept-token"), CreatedBy: "admin@example.com", CreatedAt: now, SentAt: now, ExpiresAt: now.Add(inviteTTL)},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.acceptInvite(httptest.NewRequest(http.MethodPost, "/verify-code", nil), ids[0], "jo@partner.org", now)
	as, err := srv.store.ListRoleAssignments(context.Background(), "ledger")
	if err != nil || len(as) != 0 {
		t.Errorf("accepting a @team invitation gave %+v (%v), want nothing", as, err)
	}
}

// A choice of a team whose membership has ended is forgotten at the
// next request, even with one membership left, so that extending the
// membership later does not take the old choice up again.
func TestExpiredChoiceIsNotRevived(t *testing.T) {
	srv, sender, clk := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "amy@example.com", clk.Now().Add(10*time.Minute), "user")
	mustMember(t, srv, "ledger", "south", "amy@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	choose(t, amy, "ledger", "north")
	wantTeam(t, "north chosen", amy.get("/verify", roleGuard("ledger", "")), "north", "user")
	clk.add(10*time.Minute + roleCacheTTL)
	wantTeam(t, "north ended, south left", amy.get("/verify", roleGuard("ledger", "")), "south", "user")
	if got, _ := srv.store.TeamChoice(context.Background(), sessionOf(t, srv, amy).SID, "ledger"); got != "" {
		t.Errorf("the ended membership's choice %q was kept", got)
	}
	// An administrator extends north: the person chooses again.
	mustMember(t, srv, "ledger", "north", "amy@example.com", clk.Now().Add(time.Hour), "user")
	wantChoice(t, "north extended", amy.get("/verify", roleGuard("ledger", "")), "ledger")
}

// An open invitation to a role of a @team app is no reason to sign in,
// and its link is answered as one the gateway does not recognise; an
// invitation to an app-wide role is unchanged.
func TestTeamInvitationGivesNoSignIn(t *testing.T) {
	srv, _, clk := teamServer(t, nil)
	now := clk.Now()
	invs := []store.Invitation{
		{Email: "jo@partner.org", App: "ledger", Role: "user", TokenHash: otp.Hash("ledger-invite-token"), CreatedBy: "admin@example.com", CreatedAt: now, SentAt: now, ExpiresAt: now.Add(inviteTTL)},
		{Email: "kim@partner.org", App: "caffeine", Role: "user", TokenHash: otp.Hash("caffeine-invite-token"), CreatedBy: "admin@example.com", CreatedAt: now, SentAt: now, ExpiresAt: now.Add(inviteTTL)},
	}
	if _, err := srv.store.CreateInvitations(context.Background(), invs, nil); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	ctx := context.Background()
	if srv.mayHoldRoleNow(ctx, "jo@partner.org", true) {
		t.Error("an invitation to a @team app's role lets its address sign in")
	}
	if srv.roleData(ctx).invited["jo@partner.org"] {
		t.Error("the role data counts an invitation to a @team app's role")
	}
	if !srv.mayHoldRoleNow(ctx, "kim@partner.org", true) {
		t.Error("an invitation to an app-wide role no longer lets its address sign in")
	}
	c := newClient(t, srv.Handler())
	if rec := c.get("/invite/ledger-invite-token", nil); rec.Code != http.StatusNotFound {
		t.Errorf("the @team invitation's link = %d, want 404", rec.Code)
	}
	if rec := c.get("/invite/caffeine-invite-token", nil); rec.Code != http.StatusOK {
		t.Errorf("the app-wide invitation's link = %d, want 200", rec.Code)
	}
}

// The members API refuses an app that uses teams, with the answer a
// group the app may not read gets; another app reads as before.
func TestMembersAPIRefusesATeamApp(t *testing.T) {
	srv, h := membersServer(t)
	testGuardApp(t, srv, "digest")
	if rec := membersGet(h, "/v1/groups/coordinators/members", digestToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("before @team: %d", rec.Code)
	}
	srv.appRoles.Apps["digest"].Team = true
	rec := membersGet(h, "/v1/groups/coordinators/members", digestToken, nil)
	missing := membersGet(h, "/v1/groups/reviewers/members", digestToken, nil)
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "amy@example.com") || rec.Body.String() != missing.Body.String() {
		t.Errorf("a @team app reading its own group = %d %s", rec.Code, rec.Body)
	}
	if rec := membersGet(h, "/v1/groups/reviewers/members", otherToken, nil); rec.Code != http.StatusOK {
		t.Errorf("another app = %d", rec.Code)
	}
}

// The choice page gives an app that does not use teams, an unknown
// name and a @team app the person is not a member of the same answer,
// naming no app, so it cannot tell anyone which apps use teams.
func TestChoicePageRevealsNoApp(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	mustTeam(t, srv, "ledger", "north")
	mustTeam(t, srv, "ledger", "south")
	mustMember(t, srv, "ledger", "north", "bob@example.com", time.Time{}, "user")
	mustMember(t, srv, "ledger", "south", "bob@example.com", time.Time{}, "user")
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	var first string
	for i, app := range []string{"ledger", "caffeine", "nowhere"} {
		rec := amy.get("/team?app="+app, nil)
		body := html.UnescapeString(rec.Body.String())
		if rec.Code != http.StatusForbidden || !strings.Contains(body, msgTeamNoneTitle) || strings.Contains(body, app) {
			t.Errorf("%s: status %d, or the page names the app:\n%s", app, rec.Code, body)
		}
		if i == 0 {
			first = body
		} else if body != first {
			t.Errorf("%s: the page differs from a non-member's", app)
		}
	}
	// A choice posted for each gets the same refusal too.
	bob := newClient(t, srv.Handler())
	loginAs(t, bob, sender, "bob@example.com", nil)
	csrf := extractCSRF(t, bob.get("/team?app=ledger", nil).Body.String())
	var answers []string
	for _, app := range []string{"ledger", "caffeine"} {
		rec := bob.postForm("/team", url.Values{"csrf": {csrf}, "app": {app}, "team": {"east"}})
		answers = append(answers, strings.ReplaceAll(rec.Body.String(), app, "APP"))
		if rec.Code != http.StatusForbidden {
			t.Errorf("a choice in %s: status %d, want 403", app, rec.Code)
		}
	}
	if answers[0] != answers[1] {
		t.Error("a choice in an app without @team is answered differently from a forged one")
	}
}
