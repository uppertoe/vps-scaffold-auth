package restoreguard

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func keyring(t *testing.T, current, previous string) *secretbox.Keyring {
	t.Helper()
	var prev []byte
	if previous != "" {
		prev = []byte(strings.Repeat(previous, 32))
	}
	kr, err := secretbox.NewKeyring([]byte(strings.Repeat(current, 32)), prev)
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func openWhich(kr *secretbox.Keyring) func(string) (string, bool, error) {
	return func(s string) (string, bool, error) {
		p, k, err := kr.OpenWhich(s)
		return p, k == secretbox.Current, err
	}
}

// TestRotationKeepsTheLedgerReadable: a key rotation seals the ledger again
// under the new key before the old one is retired, so a later restore of a
// backup from before the rotation, with the old key set as previous, makes
// the removals again from a ledger the new key alone opens.
func TestRotationKeepsTheLedgerReadable(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.kr = keyring(t, "a", "")
	e.start()
	h := seed(t, ctx, e.g.Wrap(e.st))
	path := e.backup()
	if _, err := e.g.Wrap(e.st).DeletePasskey(ctx, "amy@example.com", h.passkeyID); err != nil {
		t.Fatal(err)
	}
	e.stop()

	// The rotation's start: both keys, the ledger sealed again, then the
	// previous key retired.
	rotating := keyring(t, "b", "a")
	e.kr = rotating
	e.start()
	e.g.ResealLedger(openWhich(rotating))
	e.stop()
	if _, bad, _ := ReadLedger(e.dir, keyring(t, "b", "").Open); bad != 0 {
		t.Fatalf("%d lines do not open with the new key alone after the rotation", bad)
	}

	// The restore of the backup from before the rotation.
	e.putBack(path)
	e.kr = rotating
	v, entries := e.start()
	if !v.Restored || !v.Known || v.Partial || len(entries) != 1 {
		t.Fatalf("verdict %+v, entries %+v", v, entries)
	}
	if rep := e.g.Replay(ctx, entries); rep.Failed != 0 {
		t.Fatalf("replay: %+v", rep)
	}
	if _, ok, _ := e.st.PasskeyByCredentialID(ctx, h.cred); ok {
		t.Error("the passkey removed before the rotation is back")
	}
}

// TestUnreadableLineMakesTheRecordPartial: a line the keys cannot open is
// never taken as "nothing was removed": the record is partial.
func TestUnreadableLineMakesTheRecordPartial(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.kr = keyring(t, "a", "")
	e.start()
	h := seed(t, ctx, e.g.Wrap(e.st))
	path := e.backup()
	if _, err := e.g.Wrap(e.st).DeletePasskey(ctx, "amy@example.com", h.passkeyID); err != nil {
		t.Fatal(err)
	}
	e.stop()
	e.putBack(path)
	e.kr = keyring(t, "c", "") // the key the ledger was sealed with is gone
	v, entries := e.start()
	if !v.Restored || (v.Known && !v.Partial) || len(entries) != 0 {
		t.Fatalf("verdict %+v, entries %+v", v, entries)
	}
}

// TestRemovalRecordedUnderTheDatabasesGeneration: a command beside the
// gateway moves the generation on; the gateway's next removal is recorded
// under the database's generation, not its own older copy, and its own move
// of the generation follows on.
func TestRemovalRecordedUnderTheDatabasesGeneration(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	cli := Open(e.dir, e.st, e.now)
	if err := cli.LoadRow(ctx); err != nil {
		t.Fatal(err)
	}
	nothing := func() error { return nil }
	if err := cli.Revoke(ctx, func() ([]Removal, error) { return one(KindMember, "ward", "a@example.com"), nil }, nothing); err != nil {
		t.Fatal(err)
	}
	moved, _, _ := e.st.RestoreGuard(ctx)
	if err := e.g.Revoke(ctx, func() ([]Removal, error) { return one(KindMember, "ward", "b@example.com"), nil }, nothing); err != nil {
		t.Fatal(err)
	}
	all := removalsIn(t, e.dir)
	if last := all[len(all)-1]; last.Gen != moved.Gen {
		t.Fatalf("the gateway's removal was recorded under generation %d, want %d", last.Gen, moved.Gen)
	}
	if after, _, _ := e.st.RestoreGuard(ctx); after.Gen != moved.Gen+1 {
		t.Errorf("generation %d after the gateway's removal, want %d", after.Gen, moved.Gen+1)
	}
	// The numbers run on across the two processes.
	for i, x := range all {
		if x.Seq != all[0].Seq+int64(i) && x.Kind != KindCheckpoint {
			t.Errorf("line %d is numbered %d", i, x.Seq)
		}
	}
}

// TestReAddBeforeTheBackupIsKept: a membership removed and given back
// before the backup is not removed again by its restore.
func TestReAddBeforeTheBackupIsKept(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	st := e.g.Wrap(e.st)
	seed(t, ctx, st)
	if err := st.RemoveGroupMember(ctx, "ward", "kim@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddGroupMembers(ctx, "ward", []string{"kim@example.com"}); err != nil {
		t.Fatal(err)
	}
	path := e.backup()
	if err := st.RemoveGroupMember(ctx, "ward", "mo@example.com"); err != nil {
		t.Fatal(err)
	}
	e.putBack(path)
	_, entries := e.start()
	e.g.Replay(ctx, entries)
	members, _ := e.st.ListGroupMembers(ctx, "ward")
	if strings.Join(members, ",") != "kim@example.com" {
		t.Errorf("the list holds %v, want kim alone", members)
	}
}

// TestUnrecordedRemovalIsMadeAndMarked: a removal whose record cannot be
// written is made all the same, and the record is marked incomplete, in the
// generation file and the database, so that a restore of a backup from
// before it reports a partial record and -check-revocations fails.
func TestUnrecordedRemovalIsMadeAndMarked(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	h := seed(t, ctx, e.g.Wrap(e.st))
	path := e.backup()
	ld := filepath.Dir(ledgerPath(e.dir))
	os.Chmod(ledgerPath(e.dir), 0o400)
	t.Cleanup(func() { os.Chmod(ld, 0o700); os.Chmod(ledgerPath(e.dir), 0o600) })
	if f, err := os.OpenFile(ledgerPath(e.dir), os.O_WRONLY|os.O_APPEND, 0); err == nil {
		f.Close()
		t.Skip("the ledger could still be written (running as root)")
	}
	if _, err := e.g.Wrap(e.st).DeletePasskey(ctx, "amy@example.com", h.passkeyID); err != nil {
		t.Fatalf("the removal was held back by its record: %v", err)
	}
	if _, ok, _ := e.st.PasskeyByCredentialID(ctx, h.cred); ok {
		t.Fatal("the passkey was not removed")
	}
	if since, _ := e.g.Incomplete(); since.IsZero() {
		t.Fatal("the record was not marked incomplete")
	}
	if row, _, _ := e.st.RestoreGuard(ctx); row.IncompleteSince.IsZero() {
		t.Error("the database was not marked")
	}
	if st, _ := readState(e.dir); st == nil || st.IncSince == 0 {
		t.Error("the generation file was not marked")
	}
	os.Chmod(ledgerPath(e.dir), 0o600)
	e.putBack(path)
	v, _ := e.start()
	if !v.Restored || (v.Known && !v.Partial) {
		t.Fatalf("a restore from before the unrecorded removal: %+v", v)
	}
	e.g.Settle(ctx, e.clock)
	if r, _ := Inspect(e.dir, e.dbPath, nil); !strings.Contains(strings.Join(r.Lines, "\n"), "lacked a removal") {
		t.Errorf("Inspect did not report the incomplete record:\n%s", strings.Join(r.Lines, "\n"))
	}
}

// TestGapMakesTheRecordPartial: a copy missing a line reaches only to the
// line before the gap.
func TestGapMakesTheRecordPartial(t *testing.T) {
	ctx := context.Background()
	kr := keyring(t, "a", "")
	backup, _, late, h := rebuildScene(t, kr)
	lines := strings.Split(strings.TrimSpace(string(late)), "\n")
	// Drop the line before the last: the card's withdrawal is the last.
	var kept []string
	var dropped Entry
	for i, l := range lines {
		if i == len(lines)-2 {
			json.Unmarshal([]byte(l), &dropped)
			continue
		}
		kept = append(kept, l)
	}
	rebuilt := newEnv(t)
	rebuilt.kr = kr
	rebuilt.putBack(backup)
	copyLedger(t, []byte(strings.Join(kept, "\n")+"\n"), rebuilt.dir)
	v, entries := rebuilt.start()
	if !v.Known || !v.Partial || v.ReachesTo.Unix() > dropped.At {
		t.Fatalf("verdict %+v", v)
	}
	rebuilt.g.Replay(ctx, entries)
	if c, _, _ := rebuilt.st.GetBreakGlassCode(ctx, h.withdrawnID); c.Status == store.BreakGlassActive {
		t.Error("a removal after the gap was not made again")
	}
	if r, _ := Inspect(rebuilt.dir, rebuilt.dbPath, kr.Open); r.Holds || !strings.Contains(strings.Join(r.Lines, "\n"), MsgCheckGap) {
		t.Errorf("Inspect did not report the gap:\n%s", strings.Join(r.Lines, "\n"))
	}
}

// TestNoGuardRowAcceptsOneLineageOnly: a database without a guard of its
// own takes the entries written at or after its newest admin log entry,
// from the one lineage the ledger holds, and refuses a ledger of two.
func TestNoGuardRowAcceptsOneLineageOnly(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	mk := func(l string, seq int64, t int64) Entry {
		return Entry{Lineage: l, Seq: seq, Gen: 1, At: t, Kind: KindMember, Args: []string{"w", "a@example.com"}}
	}
	one := []Entry{mk("L", 1, at.Unix()-1), mk("L", 2, at.Unix()), mk("L", 3, at.Unix()+5)}
	v := Verdict{Known: true, Lineage: "L", Since: at}
	if got := selectEntries(one, v); len(got) != 2 {
		t.Errorf("%d entries at or after the admin log's newest, want 2", len(got))
	}
	two := append(one, mk("M", 1, at.Unix()+9))
	lineages := map[string]bool{}
	for _, e := range two {
		lineages[e.Lineage] = true
	}
	if len(lineages) != 2 {
		t.Fatal("setup")
	}
	e := newEnv(t)
	e.start()
	if err := e.st.RecordAdminEvent(context.Background(), store.AdminEvent{Actor: "a", Action: "x", CreatedAt: at}); err != nil {
		t.Fatal(err)
	}
	v2 := e.g.scope(context.Background(), Verdict{}, nil, two, two, 0)
	if v2.Known {
		t.Errorf("a ledger of two lineages was taken for a database without a guard: %+v", v2)
	}
	v3 := e.g.scope(context.Background(), Verdict{}, nil, one, one, 0)
	if !v3.Known || v3.Lineage != "L" || !v3.Partial {
		t.Errorf("a ledger of one lineage: %+v", v3)
	}
}

func TestMountCheckFollowsSymlinks(t *testing.T) {
	link := filepath.Join(t.TempDir(), "guard")
	if err := os.Symlink("/dev", link); err != nil {
		t.Fatal(err)
	}
	if !isMountPoint(link) {
		t.Error("a link to a mount point was refused")
	}
	plain := filepath.Join(t.TempDir(), "plain")
	os.Mkdir(plain, 0o700)
	if isMountPoint(plain) {
		t.Error("a plain directory was taken for a mount point")
	}
}

// TestBadLinesMakeTheRecordPartial: a line that cannot be read or opened,
// even beside readable ones, makes the record partial and fails the drill.
func TestBadLinesMakeTheRecordPartial(t *testing.T) {
	e := newEnv(t)
	e.start()
	row, _, _ := e.st.RestoreGuard(context.Background())
	entries := removalsIn(t, e.dir)
	raw, _, _ := readLedger(e.dir)
	all := append(entries, raw...)
	v := e.g.scope(context.Background(), Verdict{Known: true, Lineage: row.Lineage, From: row.Gen}, &row, all, raw, 0)
	if !v.Known || v.Partial {
		t.Fatalf("an unbroken local ledger: %+v", v)
	}
	v = e.g.scope(context.Background(), Verdict{Known: true, Lineage: row.Lineage, From: row.Gen}, &row, all, raw, 1)
	if !v.Partial {
		t.Errorf("a bad line left the record whole: %+v", v)
	}
	f, _ := os.OpenFile(ledgerPath(e.dir), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("garbage\n")
	f.Close()
	if r, _ := Inspect(e.dir, e.dbPath, nil); r.Holds {
		t.Errorf("Inspect held with a bad line:\n%s", strings.Join(r.Lines, "\n"))
	}
}

// TestRenumberedLineDoesNotCloseAGap: a genuine sealed line given another
// number in clear, to stand in for a missing one, is refused, so the gap
// stays.
func TestRenumberedLineDoesNotCloseAGap(t *testing.T) {
	kr := keyring(t, "a", "")
	_, _, late, _ := rebuildScene(t, kr)
	lines := strings.Split(strings.TrimSpace(string(late)), "\n")
	var missing, stand Entry
	json.Unmarshal([]byte(lines[len(lines)-2]), &missing)
	json.Unmarshal([]byte(lines[0]), &stand)
	stand.Seq = missing.Seq
	b, _ := json.Marshal(stand)
	kept := append(append(append([]string{}, lines[:len(lines)-2]...), lines[len(lines)-1]), string(b))
	dir := t.TempDir()
	copyLedger(t, []byte(strings.Join(kept, "\n")+"\n"), dir)
	raw, _, err := readLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	opened, bad := openEntries(raw, kr.Open)
	if _, _, gap := reach(opened, raw, missing.Lineage); !gap || bad != 1 {
		t.Fatalf("a renumbered line closed the gap (gap %v, %d refused)", gap, bad)
	}
}
