package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func wsStore(t *testing.T) *SQLite {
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
	rs, err := st.ListWorkspaceRoles(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rs {
		out = append(out, r.App+"/"+r.Workspace+"/"+r.Email+"/"+r.Role)
	}
	return strings.Join(out, ",")
}

// A role is given only to a member of a live workspace; taking one, or
// removing a member, touches that workspace alone; an ID is never used
// twice in an app; retiring deletes members, roles and choices.
func TestWorkspaceStoreIsolation(t *testing.T) {
	ctx := context.Background()
	st := wsStore(t)
	now := time.Now()
	for _, w := range []Workspace{{App: "ledger", ID: "north"}, {App: "ledger", ID: "south"}, {App: "atlas", ID: "north"}} {
		w.Name, w.CreatedAt = w.ID, now
		if err := st.CreateWorkspace(ctx, w, ev()); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateWorkspace(ctx, Workspace{App: "ledger", ID: "north", Name: "again", CreatedAt: now}, ev()); err != ErrWorkspaceExists {
		t.Fatalf("a second north in ledger: %v", err)
	}
	if err := st.GiveWorkspaceRole(ctx, WorkspaceRole{App: "ledger", Workspace: "north", Email: "amy@example.com", Role: "user", CreatedAt: now}, ev()); err != ErrNotAMember {
		t.Fatalf("a role for a non-member: %v", err)
	}
	for _, k := range []struct{ app, ws string }{{"ledger", "north"}, {"ledger", "south"}, {"atlas", "north"}} {
		if err := st.PutWorkspaceMember(ctx, WorkspaceMember{App: k.app, Workspace: k.ws, Email: "Amy@Example.com", CreatedAt: now}, ev()); err != nil {
			t.Fatal(err)
		}
		for _, r := range []string{"admin", "user"} {
			if err := st.GiveWorkspaceRole(ctx, WorkspaceRole{App: k.app, Workspace: k.ws, Email: "amy@example.com", Role: r, CreatedAt: now}, ev()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := st.TakeWorkspaceRole(ctx, "ledger", "north", "amy@example.com", "admin", nil); err != nil {
		t.Fatal(err)
	}
	if got, want := rolesOf(t, st), "atlas/north/amy@example.com/admin,atlas/north/amy@example.com/user,ledger/north/amy@example.com/user,ledger/south/amy@example.com/admin,ledger/south/amy@example.com/user"; got != want {
		t.Errorf("after taking north's admin role:\n%s\nwant\n%s", got, want)
	}
	if err := st.RemoveWorkspaceMember(ctx, "ledger", "south", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if got, want := rolesOf(t, st), "atlas/north/amy@example.com/admin,atlas/north/amy@example.com/user,ledger/north/amy@example.com/user"; got != want {
		t.Errorf("after removing amy from south:\n%s\nwant\n%s", got, want)
	}
	// A session's choice goes with the session, with the member's removal,
	// and with the workspace's retirement.
	sid, err := st.CreateSession(ctx, Session{Hash: []byte("h1"), Email: "amy@example.com", SignedIn: now, Renewed: now, TTL: time.Hour, Expires: now.Add(time.Hour), LastSeen: now})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetWorkspaceChoice(ctx, sid, "ledger", "north"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetWorkspaceChoice(ctx, sid, "atlas", "north"); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveWorkspaceMember(ctx, "atlas", "north", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	if c, _ := st.WorkspaceChoice(ctx, sid, "atlas"); c != "" {
		t.Errorf("the choice of a workspace the member was removed from is kept: %q", c)
	}
	if c, _ := st.WorkspaceChoice(ctx, sid, "ledger"); c != "north" {
		t.Errorf("ledger's choice is %q, want north", c)
	}
	if err := st.DeleteSessions(ctx, []int64{sid}); err != nil {
		t.Fatal(err)
	}
	if c, _ := st.WorkspaceChoice(ctx, sid, "ledger"); c != "" {
		t.Errorf("the choice outlived its session: %q", c)
	}
	if err := st.RetireWorkspace(ctx, "ledger", "north", now, nil); err != nil {
		t.Fatal(err)
	}
	if got := rolesOf(t, st); got != "" {
		t.Errorf("roles after the retirements: %s", got)
	}
	if err := st.PutWorkspaceMember(ctx, WorkspaceMember{App: "ledger", Workspace: "north", Email: "bob@example.com", CreatedAt: now}, ev()); err != ErrNoSuchWorkspace {
		t.Errorf("a member of a retired workspace: %v", err)
	}
	if err := st.CreateWorkspace(ctx, Workspace{App: "ledger", ID: "north", Name: "again", CreatedAt: now}, ev()); err != ErrWorkspaceExists {
		t.Errorf("a retired ID used again: %v", err)
	}
}

// A session's choice of a workspace is forgotten when the workspace is
// retired and when its member is removed from it, and only then; and a
// role is never given in a retired workspace, even to a member whose row
// is left over in it.
func TestWorkspaceChoicesAreForgotten(t *testing.T) {
	ctx := context.Background()
	st := wsStore(t)
	now := time.Now()
	for _, id := range []string{"north", "south", "east"} {
		if err := st.CreateWorkspace(ctx, Workspace{App: "ledger", ID: id, Name: id, CreatedAt: now}, ev()); err != nil {
			t.Fatal(err)
		}
		if err := st.PutWorkspaceMember(ctx, WorkspaceMember{App: "ledger", Workspace: id, Email: "amy@example.com", CreatedAt: now}, ev()); err != nil {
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
	for sid, ws := range map[int64]string{a: "north", b: "south", c: "east"} {
		if err := st.SetWorkspaceChoice(ctx, sid, "ledger", ws); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RetireWorkspace(ctx, "ledger", "north", now, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveWorkspaceMember(ctx, "ledger", "south", "amy@example.com", nil); err != nil {
		t.Fatal(err)
	}
	for sid, want := range map[int64]string{a: "", b: "", c: "east"} {
		if got, _ := st.WorkspaceChoice(ctx, sid, "ledger"); got != want {
			t.Errorf("session %d's choice is %q, want %q", sid, got, want)
		}
	}
	// A membership row left in a retired workspace (no path writes one,
	// so it is made here by hand) is given no role.
	if _, err := st.db.ExecContext(ctx, `UPDATE workspaces SET retired_at = ? WHERE app = 'ledger' AND id = 'east'`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := st.GiveWorkspaceRole(ctx, WorkspaceRole{App: "ledger", Workspace: "east", Email: "amy@example.com", Role: "user", CreatedAt: now}, ev()); err != ErrNotAMember {
		t.Errorf("a role in a retired workspace: %v, want ErrNotAMember", err)
	}
}

// The access review removes a workspace role only while it is exactly as
// it was read.
func TestRemoveUnusedWorkspaceRolesKeepsARegivenRole(t *testing.T) {
	ctx := context.Background()
	st := wsStore(t)
	now := time.Now().Truncate(time.Second)
	if err := st.CreateWorkspace(ctx, Workspace{App: "ledger", ID: "north", Name: "n", CreatedAt: now}, ev()); err != nil {
		t.Fatal(err)
	}
	if err := st.PutWorkspaceMember(ctx, WorkspaceMember{App: "ledger", Workspace: "north", Email: "amy@example.com", CreatedAt: now}, ev()); err != nil {
		t.Fatal(err)
	}
	r := WorkspaceRole{App: "ledger", Workspace: "north", Email: "amy@example.com", Role: "user", CreatedAt: now}
	if err := st.GiveWorkspaceRole(ctx, r, ev()); err != nil {
		t.Fatal(err)
	}
	stale := r
	stale.CreatedAt = now.Add(-time.Hour)
	if got, err := st.RemoveUnusedWorkspaceRoles(ctx, []WorkspaceRole{stale}, []AdminEvent{ev()}); err != nil || len(got) != 0 {
		t.Fatalf("a role read before it was given again: removed %v (%v)", got, err)
	}
	if got, err := st.RemoveUnusedWorkspaceRoles(ctx, []WorkspaceRole{r}, []AdminEvent{ev()}); err != nil || len(got) != 1 {
		t.Fatalf("the role as read: removed %v (%v)", got, err)
	}
}
