package restoreguard

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func wsEvent() store.AdminEvent {
	return store.AdminEvent{Actor: "test", Action: "test", CreatedAt: time.Now()}
}

// TestWorkspaceRemovalSurvivesARestore: each workspace removal made through
// the wrapped store after the backup (a member removed, a member's end
// brought forward, one role taken, a workspace retired) is made again after
// the restore, in its own workspace only; an end moved later is not a
// removal.
func TestWorkspaceRemovalSurvivesARestore(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	for _, ws := range []string{"north", "south", "east"} {
		if err := st.CreateWorkspace(ctx, store.Workspace{App: "ledger", ID: ws, Name: ws, CreatedAt: time.Now()}, wsEvent()); err != nil {
			t.Fatal(err)
		}
	}
	later := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	for _, m := range []struct{ ws, email string }{{"north", "amy@example.com"}, {"south", "amy@example.com"}, {"north", "bob@example.com"}, {"east", "cat@example.com"}, {"south", "dan@example.com"}} {
		if err := st.PutWorkspaceMember(ctx, store.WorkspaceMember{App: "ledger", Workspace: m.ws, Email: m.email, Until: later, CreatedAt: time.Now()}, wsEvent()); err != nil {
			t.Fatal(err)
		}
		for _, r := range []string{"user", "admin"} {
			if err := st.GiveWorkspaceRole(ctx, store.WorkspaceRole{App: "ledger", Workspace: m.ws, Email: m.email, Role: r, CreatedAt: time.Now()}, wsEvent()); err != nil {
				t.Fatal(err)
			}
		}
	}
	path := e.backup()

	if err := st.TakeWorkspaceRole(ctx, "ledger", "north", "amy@example.com", "admin", nil); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveWorkspaceMember(ctx, "ledger", "north", "bob@example.com", nil); err != nil {
		t.Fatal(err)
	}
	sooner := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	if err := st.PutWorkspaceMember(ctx, store.WorkspaceMember{App: "ledger", Workspace: "south", Email: "amy@example.com", Until: sooner, CreatedAt: time.Now()}, wsEvent()); err != nil {
		t.Fatal(err)
	}
	if err := st.PutWorkspaceMember(ctx, store.WorkspaceMember{App: "ledger", Workspace: "south", Email: "dan@example.com", Until: later.Add(time.Hour), CreatedAt: time.Now()}, wsEvent()); err != nil {
		t.Fatal(err)
	}
	if err := st.RetireWorkspace(ctx, "ledger", "east", time.Now(), nil); err != nil {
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
	roles, _ := e.st.ListWorkspaceRoles(ctx)
	var got []string
	for _, r := range roles {
		got = append(got, r.Workspace+"/"+r.Email+"/"+r.Role)
	}
	want := "north/amy@example.com/user,south/amy@example.com/admin,south/amy@example.com/user,south/dan@example.com/admin,south/dan@example.com/user"
	if strings.Join(got, ",") != want {
		t.Errorf("roles after the replay:\n%s\nwant\n%s", strings.Join(got, ","), want)
	}
	members, _ := e.st.ListWorkspaceMembers(ctx)
	for _, m := range members {
		switch {
		case m.Email == "bob@example.com" || m.Workspace == "east":
			t.Errorf("a removed membership is back: %+v", m)
		case m.Workspace == "south" && m.Email == "amy@example.com" && !m.Until.Equal(sooner):
			t.Errorf("amy's end in south is %v, want %v", m.Until, sooner)
		case m.Workspace == "north" && m.Email == "amy@example.com" && !m.Until.Equal(later):
			t.Errorf("amy's end in north moved: %v", m.Until)
		}
	}
	spaces, _ := e.st.ListWorkspaces(ctx)
	for _, w := range spaces {
		if w.ID == "east" && w.RetiredAt.IsZero() {
			t.Error("the retired workspace is in use again")
		}
	}
}

// TestRetiredIdNotReusableAfterRestore: a workspace made after the backup
// and retired is not in the restored database; the replay inserts it
// retired, so its ID is never given to another workspace of the app.
func TestRetiredIdNotReusableAfterRestore(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	path := e.backup()
	if err := st.CreateWorkspace(ctx, store.Workspace{App: "ledger", ID: "north", Name: "North", CreatedAt: time.Now()}, wsEvent()); err != nil {
		t.Fatal(err)
	}
	if err := st.RetireWorkspace(ctx, "ledger", "north", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	e.putBack(path)
	_, entries := e.start()
	if rep := e.g.Replay(ctx, entries); rep.Failed != 0 {
		t.Fatalf("replay: %+v", rep)
	}
	err := e.st.CreateWorkspace(ctx, store.Workspace{App: "ledger", ID: "north", Name: "North again", CreatedAt: time.Now()}, wsEvent())
	if err != store.ErrWorkspaceExists {
		t.Fatalf("re-creating a retired ID after the restore: %v, want ErrWorkspaceExists", err)
	}
	// Another app may use the same ID: workspaces are per app.
	if err := e.st.CreateWorkspace(ctx, store.Workspace{App: "atlas", ID: "north", Name: "North", CreatedAt: time.Now()}, wsEvent()); err != nil {
		t.Fatalf("another app's north: %v", err)
	}
}
