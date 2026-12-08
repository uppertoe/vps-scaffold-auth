package server

import (
	"context"
	"html"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// A fact the grid lacks is shown as missing and never left out: a role with
// no end date says so, and an app the person has never used says so. Only a
// direct grant to the person carries an End, which posts to the same review
// as the app's own page.
func TestPersonGridShowsMissingFactsAndEndsOnlyAGrant(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := peopleServer(t)
	amy := newClient(t, srv.Handler())
	loginAs(t, amy, sender, "amy@example.com", nil)
	amy.get("/verify", guardFor("lst"))
	time.Sleep(50 * time.Millisecond)

	page := c.get("/admin/people?email=amy%40example.com", nil).Body.String()
	rows := personGrid(page)
	if len(rows) < 5 {
		t.Fatalf("only %d rows: %+v", len(rows), rows)
	}
	for _, r := range rows {
		app := r.Cells[0]
		grant := strings.HasPrefix(r.Cells[2], "A grant to")
		if r.End != grant {
			t.Errorf("%s through %q: End = %v", app, r.Cells[2], r.End)
		}
		if len(r.Cells) != 6 {
			t.Errorf("%s through %q has %d cells, want the same six on every row", app, r.Cells[2], len(r.Cells))
			continue
		}
		if grant {
			if r.Cells[3] == msgGridNoEnd || !regexp.MustCompile(`^\d{1,2} [A-Z][a-z]{2} \d{4}$`).MatchString(r.Cells[3]) {
				t.Errorf("a grant with an end date shows %q", r.Cells[3])
			}
		} else if r.Cells[3] != msgGridNoEnd {
			t.Errorf("%s through %q shows %q for its end, want %q", app, r.Cells[2], r.Cells[3], msgGridNoEnd)
		}
		used := strings.HasSuffix(app, "lst")
		if used == (r.Cells[4] == msgGridNotUsed) || (used && r.Cells[4] == "") {
			t.Errorf("%s shows %q for its last use", app, r.Cells[4])
		}
	}
	if !strings.Contains(html.UnescapeString(page), `<form method="post" action="/admin/apps/per/review"><input type="hidden" name="csrf"`) ||
		!strings.Contains(page, `name="take" value="user|person|amy@example.com"`) {
		t.Error("End does not post to the app's review with the grant")
	}
	// A grant with no end date still ends the same way, and says it has none.
	mustAssign(t, srv, store.RoleAssignment{App: "dom", Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com", How: store.AssignedByAdmin, CreatedBy: "admin@example.com"})
	r := gridFind(t, personGrid(c.get("/admin/people?email=amy%40example.com", nil).Body.String()), "dom", "A grant to amy")
	if !r.End || r.Cells[3] != msgGridNoEnd {
		t.Errorf("a grant without an end date: %+v", r)
	}
}

// The line under the grid names the apps with no role for the person, in a
// natural list, and is absent when none is closed.
func TestPersonGridNamesTheAppsNotOpen(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := peopleServer(t)
	ctx := context.Background()
	page := html.UnescapeString(c.get("/admin/people?email=nobody%40else.org", nil).Body.String())
	m := regexp.MustCompile(`<p class="pv-notopen">([^<]*)</p>`).FindStringSubmatch(page)
	if m == nil || !strings.HasSuffix(m[1], " are not open to nobody.") || !strings.Contains(m[1], " and ") {
		t.Fatalf("not-open line = %v", m)
	}
	for _, held := range []string{"apply", "net"} {
		if strings.Contains(m[1], held) {
			t.Errorf("%s holds a role for a guest yet is named as not open: %s", held, m[1])
		}
	}
	// With every app held, nothing is said.
	w, err := srv.loadRolesWorld(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for name := range w.m.Apps {
		mustAssign(t, srv, store.RoleAssignment{App: name, Role: "user", Kind: store.AssignPerson, Ref: "nobody@else.org", How: store.AssignedByAdmin, CreatedBy: "admin@example.com"})
	}
	page = c.get("/admin/people?email=nobody%40else.org", nil).Body.String()
	if strings.Contains(page, `<p class="pv-notopen">`) {
		t.Error("a line says apps are not open to a person who holds a role in every app")
	}
}

// A team the person is in is a row in the grid, held through the team, and
// a line in the Teams panel; a group is a line in the Groups panel with how
// it is filled.
func TestPersonViewShowsTeamsAndGroups(t *testing.T) {
	srv, sender, _ := teamServer(t, nil)
	ctx := context.Background()
	if err := srv.store.CreateTeam(ctx, store.Team{App: "ledger", ID: "night", Name: "Night handover", CreatedAt: srv.now()},
		store.AdminEvent{Actor: "test", Action: store.AdminActionTeamCreate, CreatedAt: srv.now()}); err != nil {
		t.Fatal(err)
	}
	mustMember(t, srv, "ledger", "night", "amy@example.com", time.Time{}, "user")
	if err := srv.store.CreateGroupOfKind(ctx, "roster", "Roster", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.AddGroupMembers(ctx, "roster", []string{"amy@example.com"}); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	page := html.UnescapeString(c.get("/admin/people?email=amy%40example.com", nil).Body.String())
	r := gridFind(t, personGrid(page), "ledger", "The Night handover team")
	if r.Icon != "k-team" || r.End || r.Cells[3] != msgGridNoEnd {
		t.Errorf("the team row = %+v", r)
	}
	for _, want := range []string{`<a href="/admin/apps/ledger#team-night" title="ledger">Night handover</a>, as a member`,
		`<a href="/admin/groups/roster">Roster</a>, kept by hand`, `<symbol id="k-team"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// A team the person has left is not shown.
	if err := srv.store.RemoveTeamMember(ctx, "ledger", "night", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	page = html.UnescapeString(c.get("/admin/people?email=amy%40example.com", nil).Body.String())
	if strings.Contains(page, "Night handover") || !strings.Contains(page, msgNoTeams) {
		t.Error("a team the person has left is still shown")
	}
}
