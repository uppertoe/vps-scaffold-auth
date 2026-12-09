//go:build demo

package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func demoWS(id string, addrs ...string) (DemoTeam, []RoleAssignment) {
	now := time.Unix(1_800_000_000, 0)
	w := DemoTeam{ID: id, Created: now, Expires: now.Add(2 * time.Hour)}
	var grants []RoleAssignment
	for i, a := range addrs {
		w.Personas = append(w.Personas, DemoPersona{UID: id + "p" + string(rune('a'+i)), Key: "member", Name: "Alex Morgan", Address: a})
		grants = append(grants, RoleAssignment{App: "club", Role: "user", Kind: AssignPerson, Ref: a, Until: w.Expires})
	}
	return w, grants
}

func countRows(t *testing.T, s *SQLite, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A team is stored whole or not at all; an address held by a live
// persona or a tombstone is refused; the UNIQUE index refuses a duplicate
// even past the check; the live teams are capped.
func TestDemoTeamCreate(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	w, g := demoWS("wone", "alex.morgan.aaaaaa@demo.example.invalid", "jamie.chen.aaaaaa@demo.example.invalid")
	if err := s.CreateDemoTeam(ctx, w, g, 2); err != nil {
		t.Fatal(err)
	}
	// A second team reusing a live address is refused, and nothing of
	// it is written.
	w2, g2 := demoWS("wtwo", "taylor.reid.bbbbbb@demo.example.invalid", "alex.morgan.aaaaaa@demo.example.invalid")
	if err := s.CreateDemoTeam(ctx, w2, g2, 2); !errors.Is(err, ErrAddressTaken) {
		t.Fatalf("a live address reused: %v", err)
	}
	if n := countRows(t, s, `SELECT COUNT(*) FROM demo_workspaces WHERE id = 'wtwo'`) + countRows(t, s, `SELECT COUNT(*) FROM demo_personas WHERE workspace = 'wtwo'`) +
		countRows(t, s, `SELECT COUNT(*) FROM role_assignments WHERE ref = 'taylor.reid.bbbbbb@demo.example.invalid'`); n != 0 {
		t.Fatalf("a refused team left %d rows", n)
	}
	// The index alone refuses a duplicate address.
	if _, err := s.db.Exec(`INSERT INTO demo_personas (uid, workspace, key, name, address) VALUES ('px', 'wone', 'member', 'x', 'alex.morgan.aaaaaa@demo.example.invalid')`); err == nil {
		t.Fatal("the UNIQUE index let a duplicate address in")
	}
	// The cap.
	w3, g3 := demoWS("wthree", "taylor.reid.cccccc@demo.example.invalid")
	if err := s.CreateDemoTeam(ctx, w3, g3, 1); !errors.Is(err, ErrTeamsFull) {
		t.Fatalf("over the cap: %v", err)
	}
	// A grant that is not a person assignment with an end is refused.
	w4, g4 := demoWS("wfour", "taylor.reid.dddddd@demo.example.invalid")
	g4[0].Until = time.Time{}
	if err := s.CreateDemoTeam(ctx, w4, g4, 5); err == nil {
		t.Fatal("a grant with no end was stored")
	}
}

// Retiring deletes the personas, their codes and roles, keeps a tombstone
// for each address, marks the team revoked, and is idempotent; a
// tombstoned address is never issued again; another team is untouched.
func TestDemoTeamRetire(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	a1, a2 := "alex.morgan.aaaaaa@demo.example.invalid", "jamie.chen.bbbbbb@demo.example.invalid"
	w, g := demoWS("wone", a1)
	wb, gb := demoWS("wtwo", a2)
	for _, x := range []struct {
		w DemoTeam
		g []RoleAssignment
	}{{w, g}, {wb, gb}} {
		if err := s.CreateDemoTeam(ctx, x.w, x.g, 5); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []string{a1, a2} {
		if err := s.SaveCode(ctx, a, "hash", now.Add(10*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.RetireDemoTeam(ctx, "wone", now)
	if err != nil || len(got) != 1 || got[0] != a1 {
		t.Fatalf("retire: %v, %v", got, err)
	}
	if team, _, _ := s.DemoTeamByID(ctx, "wone"); !team.Revoked.IsZero() {
		t.Error("retiring the personas marked the team revoked before its sessions were ended")
	}
	if err := s.MarkDemoTeamRevoked(ctx, "wone", now); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM demo_personas WHERE address = ?`:   0,
		`SELECT COUNT(*) FROM codes WHERE email = ?`:             0,
		`SELECT COUNT(*) FROM role_assignments WHERE ref = ?`:    0,
		`SELECT COUNT(*) FROM demo_tombstones WHERE address = ?`: 1,
	} {
		if n := countRows(t, s, q, a1); n != want {
			t.Errorf("%s: %d, want %d", q, n, want)
		}
		if q != `SELECT COUNT(*) FROM demo_tombstones WHERE address = ?` {
			if n := countRows(t, s, q, a2); n != 1 {
				t.Errorf("the other team lost a row: %s: %d", q, n)
			}
		}
	}
	team, ok, err := s.DemoTeamByID(ctx, "wone")
	if err != nil || !ok || team.Revoked.IsZero() || len(team.Personas) != 0 {
		t.Errorf("after retiring: %+v %v %v", team, ok, err)
	}
	// Idempotent.
	if got, err := s.RetireDemoTeam(ctx, "wone", now.Add(time.Hour)); err != nil || len(got) != 0 {
		t.Errorf("a second retire: %v, %v", got, err)
	}
	if err := s.MarkDemoTeamRevoked(ctx, "wone", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ws2, _, _ := s.DemoTeamByID(ctx, "wone"); !ws2.Revoked.Equal(team.Revoked) {
		t.Error("a second retire moved the revocation time")
	}
	if _, err := s.RetireDemoTeam(ctx, "wnever", now); err != nil {
		t.Errorf("retiring a team never made: %v", err)
	}
	// The tombstoned address is never issued again.
	w3, g3 := demoWS("wthree", a1)
	if err := s.CreateDemoTeam(ctx, w3, g3, 5); !errors.Is(err, ErrAddressTaken) {
		t.Fatalf("a tombstoned address reissued: %v", err)
	}
	if dead, _ := s.DemoTombstoned(ctx, a1); !dead {
		t.Error("DemoTombstoned is false for a retired address")
	}
}

func TestDemoExpiredTeams(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	w, g := demoWS("wone", "alex.morgan.aaaaaa@demo.example.invalid")
	if err := s.CreateDemoTeam(ctx, w, g, 5); err != nil {
		t.Fatal(err)
	}
	if ids, _ := s.ExpiredDemoTeams(ctx, w.Expires.Add(-time.Second)); len(ids) != 0 {
		t.Errorf("expired before its time: %v", ids)
	}
	if ids, _ := s.ExpiredDemoTeams(ctx, w.Expires); len(ids) != 1 {
		t.Errorf("not expired at its time: %v", ids)
	}
	if _, err := s.RetireDemoTeam(ctx, "wone", w.Expires); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkDemoTeamRevoked(ctx, "wone", w.Expires); err != nil {
		t.Fatal(err)
	}
	if ids, _ := s.ExpiredDemoTeams(ctx, w.Expires.Add(time.Hour)); len(ids) != 0 {
		t.Errorf("a retired team is listed as expired: %v", ids)
	}
}
