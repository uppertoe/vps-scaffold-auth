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

func testKeyring(t *testing.T) *secretbox.Keyring {
	t.Helper()
	kr, err := secretbox.NewKeyring([]byte(strings.Repeat("k", 32)), nil)
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

// copyLedger copies the ledger of from into to, as the platform puts its
// off-server copy back into a rebuilt host's guard volume.
func copyLedger(t *testing.T, data []byte, to string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(ledgerPath(to)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledgerPath(to), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// rebuildScene runs a host that is backed up, then has a passkey and a
// card removed, and returns the backup, the ledger as it stood just after
// the backup, the ledger at the end, and the passkey and card.
func rebuildScene(t *testing.T, kr *secretbox.Keyring) (backup string, early, late []byte, h held) {
	t.Helper()
	ctx := context.Background()
	old := newEnv(t)
	old.kr = kr
	old.start()
	st := old.g.Wrap(old.st)
	h = seed(t, ctx, st)
	backup = old.backup()
	early, _ = os.ReadFile(ledgerPath(old.dir))
	if _, err := st.DeletePasskey(ctx, "amy@example.com", h.passkeyID); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeBreakGlassCode(ctx, h.withdrawnID); err != nil {
		t.Fatal(err)
	}
	late, _ = os.ReadFile(ledgerPath(old.dir))
	old.st.Close()
	return backup, early, late, h
}

// TestRebuiltHostReplaysTheCopiedLedger: the old host is lost; the new one
// starts on an empty database, has the backup restored under it and the
// platform's copy of the ledger put back, and makes the removals since the
// backup again, reporting how far the copy reaches.
func TestRebuiltHostReplaysTheCopiedLedger(t *testing.T) {
	ctx := context.Background()
	kr := testKeyring(t)
	backup, _, late, h := rebuildScene(t, kr)

	rebuilt := newEnv(t)
	rebuilt.kr = kr
	if v, _ := rebuilt.start(); v.Restored {
		t.Fatal("the rebuilt host's first start was taken for a restore")
	}
	rebuilt.putBack(backup)
	copyLedger(t, late, rebuilt.dir)
	v, entries := rebuilt.start()
	if !v.Restored || !v.Known || !v.Partial || v.ReachesTo.IsZero() {
		t.Fatalf("verdict: %+v", v)
	}
	rep := rebuilt.g.Replay(ctx, entries)
	if rep.Failed != 0 || rep.Entries != 2 {
		t.Fatalf("replay: %+v of %+v", rep, entries)
	}
	if _, ok, _ := rebuilt.st.PasskeyByCredentialID(ctx, h.cred); ok {
		t.Error("the passkey removed on the old host is back")
	}
	if c, _, _ := rebuilt.st.GetBreakGlassCode(ctx, h.withdrawnID); c.Status == store.BreakGlassActive {
		t.Error("the card withdrawn on the old host is active")
	}
	if err := rebuilt.g.Settle(ctx, rebuilt.clock); err != nil {
		t.Fatal(err)
	}
	if r, err := Inspect(rebuilt.dir, rebuilt.dbPath, kr.Open); err != nil || !r.Holds {
		t.Errorf("Inspect after the rebuild: %v\n%s", err, strings.Join(r.Lines, "\n"))
	}
}

// TestRebuiltHostWithAnOlderCopy: a copy taken before the removals reaches
// only to its own time, and nothing in it is made again.
func TestRebuiltHostWithAnOlderCopy(t *testing.T) {
	kr := testKeyring(t)
	backup, early, _, _ := rebuildScene(t, kr)
	rebuilt := newEnv(t)
	rebuilt.kr = kr
	rebuilt.putBack(backup)
	copyLedger(t, early, rebuilt.dir)
	v, entries := rebuilt.start()
	if !v.Restored || !v.Known || !v.Partial || len(entries) != 0 {
		t.Fatalf("verdict %+v, entries %+v", v, entries)
	}
}

// TestForgedLedgerLinesAreRefused: lines the gateway did not seal, sealed
// with another key, or moved to another generation are skipped, and
// removal is all a line can ever ask for in any case.
func TestForgedLedgerLinesAreRefused(t *testing.T) {
	kr := testKeyring(t)
	backup, early, _, h := rebuildScene(t, kr)
	other, err := secretbox.NewKeyring([]byte(strings.Repeat("x", 32)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var lineage string
	var gen int64
	for _, line := range strings.Split(strings.TrimSpace(string(early)), "\n") {
		var e Entry
		json.Unmarshal([]byte(line), &e)
		lineage, gen = e.Lineage, e.Gen
	}
	cred := credKey(h.cred)
	clear, _ := json.Marshal(Entry{Lineage: lineage, Gen: gen + 1, At: time.Now().Unix(), Kind: KindPasskey, Args: []string{cred}})
	wrongKey, _ := sealEntry(Entry{Lineage: lineage, Gen: gen + 1, At: time.Now().Unix(), Kind: KindPasskey, Args: []string{cred}}, other.Seal)
	moved, _ := sealEntry(Entry{Lineage: lineage, Gen: 0, At: time.Now().Unix(), Kind: KindPasskey, Args: []string{cred}}, kr.Seal)
	moved.Gen = gen + 1
	forged := string(early) + string(clear) + "\n"
	for _, e := range []Entry{wrongKey, moved} {
		b, _ := json.Marshal(e)
		forged += string(b) + "\n"
	}
	rebuilt := newEnv(t)
	rebuilt.kr = kr
	rebuilt.putBack(backup)
	copyLedger(t, []byte(forged), rebuilt.dir)
	_, entries := rebuilt.start()
	if len(entries) != 0 {
		t.Fatalf("forged lines were selected: %+v", entries)
	}
	if _, ok, _ := rebuilt.st.PasskeyByCredentialID(context.Background(), h.cred); !ok {
		t.Error("a forged line removed the passkey")
	}
}

// TestSealedLedgerRevealsNothing: the ledger's lines hold no address,
// credential, token hash or group in clear, only the lineage, generation
// and time.
func TestSealedLedgerRevealsNothing(t *testing.T) {
	kr := testKeyring(t)
	_, _, late, _ := rebuildScene(t, kr)
	// Each line's clear part is the lineage, number, generation and time;
	// everything else is inside the sealed field, whose base64 text can
	// contain any short word by chance, so the secrets are looked for in
	// the line with the sealed field taken out.
	lines := strings.Split(strings.TrimSpace(string(late)), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatal("the sealed ledger has no lines")
	}
	for _, line := range lines {
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatalf("a ledger line is not JSON: %v", err)
		}
		if _, ok := fields["s"]; !ok {
			t.Errorf("a ledger line has no sealed field: %s", line)
		}
		for k := range fields {
			switch k {
			case "l", "n", "g", "t", "s":
			default:
				t.Errorf("a sealed ledger line carries %q in clear", k)
			}
		}
		delete(fields, "s")
		clear, _ := json.Marshal(fields)
		for _, secret := range []string{"amy", "example.com", "hash-withdrawn", credKey([]byte("credential-of-amy")), KindPasskey, KindCard} {
			if strings.Contains(string(clear), secret) {
				t.Errorf("the sealed ledger holds %q in clear", secret)
			}
		}
	}
	raw, bad, _ := readLedger(t.TempDir())
	if len(raw) != 0 || bad != 0 {
		t.Fatal("an empty directory has a ledger")
	}
}

// TestCheckpointEveryHour: the minute's check writes a checkpoint once an
// hour, so a copy of the ledger says how far it reaches.
func TestCheckpointEveryHour(t *testing.T) {
	e := newEnv(t)
	e.start()
	count := func() int {
		raw, _, _ := readLedger(e.dir)
		n := 0
		for _, x := range raw {
			if x.Kind == KindCheckpoint {
				n++
			}
		}
		return n
	}
	start := count()
	e.clock = e.clock.Add(30 * time.Minute)
	e.g.Tick(context.Background())
	if count() != start {
		t.Fatal("a checkpoint within the hour")
	}
	e.clock = e.clock.Add(31 * time.Minute)
	e.g.Tick(context.Background())
	if count() != start+1 {
		t.Fatalf("%d checkpoints after an hour, want %d", count(), start+1)
	}
}
