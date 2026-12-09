package restoreguard

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func teamEvent() store.AdminEvent {
	return store.AdminEvent{Actor: "test", Action: "test", CreatedAt: time.Now()}
}

// TestTeamRemovalSurvivesARestore: each team removal made through
// the wrapped store after the backup (a member removed, a member's end
// brought forward, one role taken, a team retired) is made again after
// the restore, in its own team only; an end moved later is not a
// removal.
func TestTeamRemovalSurvivesARestore(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	for _, team := range []string{"north", "south", "east"} {
		if err := st.CreateTeam(ctx, store.Team{App: "ledger", ID: team, Name: team, CreatedAt: time.Now()}, teamEvent()); err != nil {
			t.Fatal(err)
		}
	}
	later := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	for _, m := range []struct{ team, email string }{{"north", "amy@example.com"}, {"south", "amy@example.com"}, {"north", "bob@example.com"}, {"east", "cat@example.com"}, {"south", "dan@example.com"}} {
		if err := st.PutTeamMember(ctx, store.TeamMember{App: "ledger", Team: m.team, Email: m.email, Until: later, CreatedAt: time.Now()}, teamEvent()); err != nil {
			t.Fatal(err)
		}
		for _, r := range []string{"user", "admin"} {
			if err := st.GiveTeamRole(ctx, store.TeamRole{App: "ledger", Team: m.team, Email: m.email, Role: r, CreatedAt: time.Now()}, teamEvent()); err != nil {
				t.Fatal(err)
			}
		}
	}
	path := e.backup()

	if err := st.TakeTeamRole(ctx, "ledger", "north", "amy@example.com", "admin", nil); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveTeamMember(ctx, "ledger", "north", "bob@example.com", nil); err != nil {
		t.Fatal(err)
	}
	sooner := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	if err := st.PutTeamMember(ctx, store.TeamMember{App: "ledger", Team: "south", Email: "amy@example.com", Until: sooner, CreatedAt: time.Now()}, teamEvent()); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTeamMember(ctx, store.TeamMember{App: "ledger", Team: "south", Email: "dan@example.com", Until: later.Add(time.Hour), CreatedAt: time.Now()}, teamEvent()); err != nil {
		t.Fatal(err)
	}
	if err := st.RetireTeam(ctx, "ledger", "east", time.Now(), nil); err != nil {
		t.Fatal(err)
	}

	e.putBack(path)
	v, entries := e.start()
	if !v.Restored || !v.Known {
		t.Fatalf("the restore was not found: %+v", v)
	}
	if len(entries) != 4 {
		t.Fatalf("%d entries to make again, want 4 (the later end is not a removal): %+v", len(entries), entries)
	}
	if rep := e.g.Replay(ctx, entries); rep.Failed != 0 {
		t.Fatalf("replay: %+v", rep)
	}
	roles, _ := e.st.ListTeamRoles(ctx)
	var got []string
	for _, r := range roles {
		got = append(got, r.Team+"/"+r.Email+"/"+r.Role)
	}
	want := "north/amy@example.com/user,south/amy@example.com/admin,south/amy@example.com/user,south/dan@example.com/admin,south/dan@example.com/user"
	if strings.Join(got, ",") != want {
		t.Errorf("roles after the replay:\n%s\nwant\n%s", strings.Join(got, ","), want)
	}
	members, _ := e.st.ListTeamMembers(ctx)
	for _, m := range members {
		switch {
		case m.Email == "bob@example.com" || m.Team == "east":
			t.Errorf("a removed membership is back: %+v", m)
		case m.Team == "south" && m.Email == "amy@example.com" && !m.Until.Equal(sooner):
			t.Errorf("amy's end in south is %v, want %v", m.Until, sooner)
		case m.Team == "north" && m.Email == "amy@example.com" && !m.Until.Equal(later):
			t.Errorf("amy's end in north moved: %v", m.Until)
		}
	}
	spaces, _ := e.st.ListTeams(ctx)
	for _, w := range spaces {
		if w.ID == "east" && w.RetiredAt.IsZero() {
			t.Error("the retired team is in use again")
		}
	}
}

// TestCreatedIdNotReusableAfterRestore: a team made after the backup,
// and still in use when the database is restored, is not in the restored
// database; the replay inserts it retired, so its ID is never given to
// other people, whom the app would show the first team's data.
func TestCreatedIdNotReusableAfterRestore(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	path := e.backup()
	if err := st.CreateTeam(ctx, store.Team{App: "ledger", ID: "acme", Name: "Acme", CreatedAt: time.Now()}, teamEvent()); err != nil {
		t.Fatal(err)
	}
	// A refused creation records nothing that a replay makes again.
	if err := st.CreateTeam(ctx, store.Team{App: "ledger", ID: "acme", Name: "Acme again", CreatedAt: time.Now()}, teamEvent()); err != store.ErrTeamExists {
		t.Fatalf("a second acme: %v", err)
	}
	e.putBack(path)
	v, entries := e.start()
	if !v.Restored || !v.Known {
		t.Fatalf("the restore was not found: %+v", v)
	}
	if len(entries) != 1 || entries[0].Kind != KindTeamCreated {
		t.Fatalf("entries to make again: %+v, want the one creation", entries)
	}
	if rep := e.g.Replay(ctx, entries); rep.Failed != 0 {
		t.Fatalf("replay: %+v", rep)
	}
	spaces, err := e.st.ListTeams(ctx)
	if err != nil || len(spaces) != 1 || spaces[0].ID != "acme" || spaces[0].RetiredAt.IsZero() {
		t.Fatalf("teams after the replay: %+v (%v), want acme, retired", spaces, err)
	}
	if err := e.st.CreateTeam(ctx, store.Team{App: "ledger", ID: "acme", Name: "Acme", CreatedAt: time.Now()}, teamEvent()); err != store.ErrTeamExists {
		t.Fatalf("acme made again after the restore: %v, want ErrTeamExists", err)
	}
	// Replaying a creation the database already holds changes nothing.
	if err := e.st.ReserveTeamID(ctx, "ledger", "acme", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CreateTeam(ctx, store.Team{App: "ledger", ID: "live", Name: "Live", CreatedAt: time.Now()}, teamEvent()); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReserveTeamID(ctx, "ledger", "live", time.Now()); err != nil {
		t.Fatal(err)
	}
	spaces, _ = e.st.ListTeams(ctx)
	for _, w := range spaces {
		if w.ID == "live" && !w.RetiredAt.IsZero() {
			t.Error("replaying a creation retired a team the database holds")
		}
	}
}

// TestRetirementReplayReservesTheID: a retirement replayed on a database
// that lacks the team (a ledger from before creations were recorded,
// or one put back short) inserts it retired, so its ID is never used again.
func TestRetirementReplayReservesTheID(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	rep := e.g.Replay(ctx, []Entry{{Kind: KindTeam, Args: []string{"ledger", "old"}, At: time.Now().Unix()}})
	if rep.Failed != 0 {
		t.Fatalf("replay: %+v", rep)
	}
	spaces, err := e.st.ListTeams(ctx)
	if err != nil || len(spaces) != 1 || spaces[0].ID != "old" || spaces[0].RetiredAt.IsZero() {
		t.Fatalf("teams after the replay: %+v (%v), want old, retired", spaces, err)
	}
	if err := e.st.CreateTeam(ctx, store.Team{App: "ledger", ID: "old", Name: "Old", CreatedAt: time.Now()}, teamEvent()); err != store.ErrTeamExists {
		t.Fatalf("old made again: %v, want ErrTeamExists", err)
	}
}

// TestRetiredIdNotReusableAfterRestore: a team made after the backup
// and retired is not in the restored database; the replay inserts it
// retired, so its ID is never given to another team of the app.
func TestRetiredIdNotReusableAfterRestore(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	path := e.backup()
	if err := st.CreateTeam(ctx, store.Team{App: "ledger", ID: "north", Name: "North", CreatedAt: time.Now()}, teamEvent()); err != nil {
		t.Fatal(err)
	}
	if err := st.RetireTeam(ctx, "ledger", "north", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	e.putBack(path)
	_, entries := e.start()
	if rep := e.g.Replay(ctx, entries); rep.Failed != 0 {
		t.Fatalf("replay: %+v", rep)
	}
	err := e.st.CreateTeam(ctx, store.Team{App: "ledger", ID: "north", Name: "North again", CreatedAt: time.Now()}, teamEvent())
	if err != store.ErrTeamExists {
		t.Fatalf("re-creating a retired ID after the restore: %v, want ErrTeamExists", err)
	}
	// Another app may use the same ID: teams are per app.
	if err := e.st.CreateTeam(ctx, store.Team{App: "atlas", ID: "north", Name: "North", CreatedAt: time.Now()}, teamEvent()); err != nil {
		t.Fatalf("another app's north: %v", err)
	}
}
