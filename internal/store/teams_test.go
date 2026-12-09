package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func teamStore(t *testing.T) *SQLite {
	t.Helper()
	st, err := OpenSQLite(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func ev() AdminEvent { return AdminEvent{Actor: "a", Action: "x", CreatedAt: time.Now()} }

func rolesOf(t *testing.T, st *SQLite) string {
	t.Helper()
	rs, err := st.ListTeamRoles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rs {
		out = append(out, r.App+"/"+r.Team+"/"+r.Email+"/"+r.Role)
	}
	return strings.Join(out, ",")
}

// A role is given only to a member of a live team; taking one, or
// removing a member, touches that team alone; an ID is never used
// twice in an app; retiring deletes members, roles and choices.
func TestTeamStoreIsolation(t *testing.T) {
	ctx := context.Background()
	st := teamStore(t)
	now := time.Now()
	for _, w := range []Team{{App: "ledger", ID: "north"}, {App: "ledger", ID: "south"}, {App: "atlas", ID: "north"}} {
		w.Name, w.CreatedAt = w.ID, now
		if err := st.CreateTeam(ctx, w, ev()); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateTeam(ctx, Team{App: "ledger", ID: "north", Name: "again", CreatedAt: now}, ev()); err != ErrTeamExists {
		t.Fatalf("a second north in ledger: %v", err)
	}
	if err := st.GiveTeamRole(ctx, TeamRole{App: "ledger", Team: "north", Email: "amy@example.com", Role: "user", CreatedAt: now}, ev()); err != ErrNotAMember {
		t.Fatalf("a role for a non-member: %v", err)
	}
	for _, k := range []struct{ app, team string }{{"ledger", "north"}, {"ledger", "south"}, {"atlas", "north"}} {
		if err := st.PutTeamMember(ctx, TeamMember{App: k.app, Team: k.team, Email: "Amy@Example.com", CreatedAt: now}, ev()); err != nil {
			t.Fatal(err)
		}
		for _, r := range []string{"admin", "user"} {
			if err := st.GiveTeamRole(ctx, TeamRole{App: k.app, Team: k.team, Email: "amy@example.com", Role: r, CreatedAt: now}, ev()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := st.TakeTeamRole(ctx, "ledger", "north", "amy@example.com", "admin", nil); err != nil {
		t.Fatal(err)
	}
	if got, want := rolesOf(t, st), "atlas/north/amy@example.com/admin,atlas/north/amy@example.com/user,ledger/north/amy@example.com/user,ledger/south/amy@example.com/admin,ledger/south/amy@example.com/user"; got != want {
		t.Errorf("after taking north's admin role:\n%s\nwant\n%s", got, want)
	}
	if err := st.RemoveTeamMember(ctx, "ledger", "south", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if got, want := rolesOf(t, st), "atlas/north/amy@example.com/admin,atlas/north/amy@example.com/user,ledger/north/amy@example.com/user"; got != want {
		t.Errorf("after removing amy from south:\n%s\nwant\n%s", got, want)
	}
	// A session's choice goes with the session, with the member's removal,
	// and with the team's retirement.
	sid, err := st.CreateSession(ctx, Session{Hash: []byte("h1"), Email: "amy@example.com", SignedIn: now, Renewed: now, TTL: time.Hour, Expires: now.Add(time.Hour), LastSeen: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTeamChoice(ctx, sid, "ledger", "north"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetTeamChoice(ctx, sid, "atlas", "north"); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveTeamMember(ctx, "atlas", "north", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if c, _ := st.TeamChoice(ctx, sid, "atlas"); c != "" {
		t.Errorf("the choice of a team the member was removed from is kept: %q", c)
	}
	if c, _ := st.TeamChoice(ctx, sid, "ledger"); c != "north" {
		t.Errorf("ledger's choice is %q, want north", c)
	}
	if err := st.DeleteSessions(ctx, []int64{sid}); err != nil {
		t.Fatal(err)
	}
	if c, _ := st.TeamChoice(ctx, sid, "ledger"); c != "" {
		t.Errorf("the choice outlived its session: %q", c)
	}
	if err := st.RetireTeam(ctx, "ledger", "north", now, nil); err != nil {
		t.Fatal(err)
	}
	if got := rolesOf(t, st); got != "" {
		t.Errorf("roles after the retirements: %s", got)
	}
	if err := st.PutTeamMember(ctx, TeamMember{App: "ledger", Team: "north", Email: "bob@example.com", CreatedAt: now}, ev()); err != ErrNoSuchTeam {
		t.Errorf("a member of a retired team: %v", err)
	}
	if err := st.CreateTeam(ctx, Team{App: "ledger", ID: "north", Name: "again", CreatedAt: now}, ev()); err != ErrTeamExists {
		t.Errorf("a retired ID used again: %v", err)
	}
}

// A session's choice of a team is forgotten when the team is
// retired and when its member is removed from it, and only then; and a
// role is never given in a retired team, even to a member whose row
// is left over in it.
func TestTeamChoicesAreForgotten(t *testing.T) {
	ctx := context.Background()
	st := teamStore(t)
	now := time.Now()
	for _, id := range []string{"north", "south", "east"} {
		if err := st.CreateTeam(ctx, Team{App: "ledger", ID: id, Name: id, CreatedAt: now}, ev()); err != nil {
			t.Fatal(err)
		}
		if err := st.PutTeamMember(ctx, TeamMember{App: "ledger", Team: id, Email: "amy@example.com", CreatedAt: now}, ev()); err != nil {
			t.Fatal(err)
		}
	}
	session := func(hash string) int64 {
		sid, err := st.CreateSession(ctx, Session{Hash: []byte(hash), Email: "amy@example.com", SignedIn: now, Renewed: now, TTL: time.Hour, Expires: now.Add(time.Hour), LastSeen: now})
		if err != nil {
			t.Fatal(err)
		}
		return sid
	}
	a, b, c := session("a"), session("b"), session("c")
	for sid, team := range map[int64]string{a: "north", b: "south", c: "east"} {
		if err := st.SetTeamChoice(ctx, sid, "ledger", team); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RetireTeam(ctx, "ledger", "north", now, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveTeamMember(ctx, "ledger", "south", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	for sid, want := range map[int64]string{a: "", b: "", c: "east"} {
		if got, _ := st.TeamChoice(ctx, sid, "ledger"); got != want {
			t.Errorf("session %d's choice is %q, want %q", sid, got, want)
		}
	}
	// A membership row left in a retired team (no path writes one,
	// so it is made here by hand) is given no role.
	if _, err := st.db.ExecContext(ctx, `UPDATE teams SET retired_at = ? WHERE app = 'ledger' AND id = 'east'`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := st.GiveTeamRole(ctx, TeamRole{App: "ledger", Team: "east", Email: "amy@example.com", Role: "user", CreatedAt: now}, ev()); err != ErrNotAMember {
		t.Errorf("a role in a retired team: %v, want ErrNotAMember", err)
	}
}

// The access review removes a team role only while it is exactly as
// it was read.
func TestRemoveUnusedTeamRolesKeepsARegivenRole(t *testing.T) {
	ctx := context.Background()
	st := teamStore(t)
	now := time.Now().Truncate(time.Second)
	if err := st.CreateTeam(ctx, Team{App: "ledger", ID: "north", Name: "n", CreatedAt: now}, ev()); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTeamMember(ctx, TeamMember{App: "ledger", Team: "north", Email: "amy@example.com", CreatedAt: now}, ev()); err != nil {
		t.Fatal(err)
	}
	r := TeamRole{App: "ledger", Team: "north", Email: "amy@example.com", Role: "user", CreatedAt: now}
	if err := st.GiveTeamRole(ctx, r, ev()); err != nil {
		t.Fatal(err)
	}
	stale := r
	stale.CreatedAt = now.Add(-time.Hour)
	if got, err := st.RemoveUnusedTeamRoles(ctx, []TeamRole{stale}, []AdminEvent{ev()}); err != nil || len(got) != 0 {
		t.Fatalf("a role read before it was given again: removed %v (%v)", got, err)
	}
	if got, err := st.RemoveUnusedTeamRoles(ctx, []TeamRole{r}, []AdminEvent{ev()}); err != nil || len(got) != 1 {
		t.Fatalf("the role as read: removed %v (%v)", got, err)
	}
}
