package restoreguard

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// held is what the test gives before the backup, and checks after the
// restore.
type held struct {
	cred                   []byte
	passkeyID              int64
	withdrawnID, replaceID int64
}

func seed(t *testing.T, ctx context.Context, st store.Store) held {
	t.Helper()
	var h held
	h.cred = []byte("credential-of-amy")
	var err error
	if h.passkeyID, err = st.CreatePasskey(ctx, store.Passkey{Email: "amy@example.com", CredentialID: h.cred, PublicKey: []byte{1}, UserHandle: []byte{2}, Alg: -7, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id   *int64
		hash string
	}{{&h.withdrawnID, "hash-withdrawn"}, {&h.replaceID, "hash-replaced"}} {
		if *c.id, err = st.CreateBreakGlassCode(ctx, store.BreakGlassCode{Label: c.hash, App: "rota", Role: "user", TokenHash: c.hash, Status: store.BreakGlassActive, CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateGroupOfKind(ctx, "ward", "Ward", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddGroupMembers(ctx, "ward", []string{"mo@example.com", "kim@example.com"}); err != nil {
		t.Fatal(err)
	}
	give := []store.RoleAssignment{
		{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: "mo@example.com", How: store.AssignedByAdmin, CreatedAt: time.Now()},
		{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: "kim@example.com", How: store.AssignedByAdmin, CreatedAt: time.Now()},
	}
	if err := st.ApplyRoleChanges(ctx, give, nil, nil); err != nil {
		t.Fatal(err)
	}
	return h
}

// TestLedgerIsReplayedAfterARestore: each removal made through the wrapped
// store after the backup is made again after the restore, and a removal
// made before the backup, and undone before it, is not.
func TestLedgerIsReplayedAfterARestore(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	h := seed(t, ctx, st)
	// Before the backup: kim is taken off the list and put back. The
	// backup holds kim on the list, which a replay must not undo.
	if err := st.RemoveGroupMember(ctx, "ward", "kim@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddGroupMembers(ctx, "ward", []string{"kim@example.com"}); err != nil {
		t.Fatal(err)
	}
	// An authenticator for ada, kept as the backup holds it.
	if err := e.st.SetTOTPSecret(ctx, "ada@example.com", "sealed"); err != nil {
		t.Fatal(err)
	}
	// A minute's check after kim's removal: the entry before the backup's
	// generation is made again (selectEntries), so the check keeps kim's
	// earlier removal out of it.
	if _, err := e.g.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	path := e.backup()

	// After the backup, everything is removed.
	if _, err := st.DeletePasskeys(ctx, "amy@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeBreakGlassCode(ctx, h.withdrawnID); err != nil {
		t.Fatal(err)
	}
	if err := st.RemintBreakGlassCode(ctx, h.replaceID, "", "hash-new"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteTOTPSecret(ctx, "ada@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveGroupMember(ctx, "ward", "mo@example.com"); err != nil {
		t.Fatal(err)
	}
	take := []store.RoleAssignment{{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: "mo@example.com"}}
	if err := st.ApplyRoleChanges(ctx, nil, take, nil); err != nil {
		t.Fatal(err)
	}
	// An edit of kim's role (taken and given back) is not a removal.
	kim := store.RoleAssignment{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: "kim@example.com", How: store.AssignedByAdmin, CreatedAt: time.Now()}
	if err := st.ApplyRoleChanges(ctx, []store.RoleAssignment{kim}, []store.RoleAssignment{kim}, nil); err != nil {
		t.Fatal(err)
	}

	e.putBack(path)
	v, entries := e.start()
	if !v.Restored || !v.Known {
		t.Fatalf("the restore was not found, or the ledger does not reach back: %+v", v)
	}
	if len(entries) != 6 {
		t.Fatalf("%d entries to make again, want 6: %+v", len(entries), entries)
	}
	rep := e.g.Replay(ctx, entries)
	if rep.Failed != 0 || rep.CardsLost != 1 || rep.Authenticators != 1 {
		t.Fatalf("replay: %+v", rep)
	}
	if err := e.g.Settle(ctx, e.clock); err != nil {
		t.Fatal(err)
	}

	if _, ok, _ := e.st.PasskeyByCredentialID(ctx, h.cred); ok {
		t.Error("the removed passkey is back")
	}
	for _, id := range []int64{h.withdrawnID, h.replaceID} {
		if c, _, _ := e.st.GetBreakGlassCode(ctx, id); c.Status == store.BreakGlassActive {
			t.Errorf("card %d is active", id)
		}
	}
	if _, ok, _ := e.st.GetTOTPSecret(ctx, "ada@example.com"); ok {
		t.Error("the removed authenticator is back")
	}
	members, _ := e.st.ListGroupMembers(ctx, "ward")
	if strings.Join(members, ",") != "kim@example.com" {
		t.Errorf("the list holds %v, want kim alone", members)
	}
	roles, _ := e.st.ListRoleAssignments(ctx, "clinic")
	if len(roles) != 1 || roles[0].Ref != "kim@example.com" {
		t.Errorf("the roles are %+v, want kim's alone", roles)
	}

	// The read-only check agrees, and a restart replays nothing.
	r, err := Inspect(e.dir, e.dbPath, e.openFn())
	if err != nil || !r.Holds {
		t.Errorf("Inspect after the response: %v %v\n%s", r.Holds, err, strings.Join(r.Lines, "\n"))
	}
	e.stop()
	if v, entries := e.start(); v.Restored || len(entries) != 0 {
		t.Errorf("a restart after the response: %+v, %d entries", v, len(entries))
	}
}

// TestInspectReportsAPendingRestore: before the start, the check fails and
// says why, with no address, credential or token in its lines.
func TestInspectReportsAPendingRestore(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	h := seed(t, ctx, st)
	path := e.backup()
	if _, err := st.DeletePasskey(ctx, "amy@example.com", h.passkeyID); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeBreakGlassCode(ctx, h.withdrawnID); err != nil {
		t.Fatal(err)
	}
	e.putBack(path)
	r, err := Inspect(e.dir, e.dbPath, e.openFn())
	if err != nil {
		t.Fatal(err)
	}
	out := strings.Join(r.Lines, "\n")
	if r.Holds {
		t.Fatalf("a pending restore was reported as holding:\n%s", out)
	}
	for _, want := range []string{
		"would treat the database as restored, because " + ReasonBehind,
		"2 recorded removals are not yet applied",
		"1 removed passkeys are still in the database",
		"1 withdrawn or replaced card codes are still active",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	for _, secret := range []string{"amy@", "hash-withdrawn", "credential-of-amy", "Y3JlZGVudGlhbC1vZi1hbXk"} {
		if strings.Contains(out, secret) {
			t.Errorf("the report holds %q", secret)
		}
	}
	// Inspect wrote nothing.
	if r2, _ := Inspect(e.dir, e.dbPath, e.openFn()); strings.Join(r2.Lines, "\n") != out {
		t.Error("a second Inspect differs")
	}
}

// TestReplayOnlyNarrows: an end date brought forward after the backup is
// brought forward again; one that the restored database already has earlier
// is left alone, and nothing is ever extended or added back.
func TestReplayOnlyNarrows(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	soon := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	later := soon.Add(30 * 24 * time.Hour)
	mo := store.RoleAssignment{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: "mo@example.com", How: store.AssignedByAdmin, CreatedAt: time.Now()}
	kim := mo
	kim.Ref, kim.Until = "kim@example.com", soon
	if err := st.ApplyRoleChanges(ctx, []store.RoleAssignment{mo, kim}, nil, nil); err != nil {
		t.Fatal(err)
	}
	path := e.backup()
	// After the backup: mo's open-ended role is given an end, and kim's end
	// is moved later (an extension, which is not recorded).
	moSoon, kimLater := mo, kim
	moSoon.Until, kimLater.Until = soon, later
	if err := st.ApplyRoleChanges(ctx, []store.RoleAssignment{moSoon}, []store.RoleAssignment{mo}, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyRoleChanges(ctx, []store.RoleAssignment{kimLater}, []store.RoleAssignment{kim}, nil); err != nil {
		t.Fatal(err)
	}
	e.putBack(path)
	_, entries := e.start()
	if len(entries) != 1 || entries[0].Kind != KindRoleUntil {
		t.Fatalf("entries: %+v", entries)
	}
	if rep := e.g.Replay(ctx, entries); rep.Failed != 0 {
		t.Fatalf("replay: %+v", rep)
	}
	got := map[string]time.Time{}
	roles, _ := e.st.ListRoleAssignments(ctx, "clinic")
	for _, r := range roles {
		got[r.Ref] = r.Until
	}
	if !got["mo@example.com"].Equal(soon) {
		t.Errorf("mo's role ends %v, want %v", got["mo@example.com"], soon)
	}
	if !got["kim@example.com"].Equal(soon) {
		t.Errorf("kim's role ends %v, want %v as the backup holds", got["kim@example.com"], soon)
	}
	// Made again on a database where the end is already earlier, or the
	// role is gone, it changes nothing.
	early := mo
	early.Until = time.Now().Add(time.Hour).Truncate(time.Second)
	if err := e.st.ApplyRoleChanges(ctx, []store.RoleAssignment{early}, []store.RoleAssignment{mo}, nil); err != nil {
		t.Fatal(err)
	}
	e.g.Replay(ctx, entries)
	roles, _ = e.st.ListRoleAssignments(ctx, "clinic")
	for _, r := range roles {
		if r.Ref == "mo@example.com" && !r.Until.Equal(early.Until) {
			t.Errorf("a replay moved mo's earlier end to %v", r.Until)
		}
	}
}

// TestReplayRemovesOnlyTheReplacedAuthenticator: a newer authenticator,
// set up before the backup, survives the replay of an older one's removal.
func TestReplayRemovesOnlyTheReplacedAuthenticator(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	if err := e.st.SetTOTPSecret(ctx, "ada@example.com", "first"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteTOTPSecret(ctx, "ada@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetTOTPSecret(ctx, "ada@example.com", "second"); err != nil {
		t.Fatal(err)
	}
	all, _, _ := readLedger(e.dir)
	rep := e.g.Replay(ctx, all)
	if _, ok, _ := e.st.GetTOTPSecret(ctx, "ada@example.com"); !ok || rep.Authenticators != 0 {
		t.Errorf("the replay removed the newer authenticator (%+v)", rep)
	}
	if err := e.st.SetTOTPSecret(ctx, "ada@example.com", "first"); err != nil {
		t.Fatal(err)
	}
	if rep := e.g.Replay(ctx, all); rep.Authenticators != 1 {
		t.Errorf("the replay left the removed authenticator (%+v)", rep)
	}
}

// TestReplayOfAGuestDeletionKeepsFedLists: the lists the deletion kept, a
// feed's, are kept by its replay.
func TestReplayOfAGuestDeletionKeepsFedLists(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	for _, l := range []string{"ward", "fed"} {
		if err := e.st.CreateGroupOfKind(ctx, l, l, store.GroupKindList); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.AddGroupMembers(ctx, l, []string{"gus@guest.net"}); err != nil {
			t.Fatal(err)
		}
	}
	path := e.backup()
	if _, err := st.DeleteGuestAccount(ctx, "gus@guest.net", func(g string) bool { return g == "fed" }); err != nil {
		t.Fatal(err)
	}
	e.putBack(path)
	_, entries := e.start()
	if rep := e.g.Replay(ctx, entries); rep.Failed != 0 || len(entries) != 1 {
		t.Fatalf("replay: %+v of %+v", rep, entries)
	}
	got, _ := e.st.GroupMembershipsOf(ctx, "gus@guest.net")
	if strings.Join(got, ",") != "fed" {
		t.Errorf("gus is on %v, want the fed list alone", got)
	}
}
