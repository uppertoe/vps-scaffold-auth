package restoreguard

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func init() {
	// Test directories are not mount points (TestGuardRefusesADirectoryThatIsNotAMount).
	RequireMountPoint = false
}

func row(lineage string, gen int64) *store.RestoreGuardRow {
	return &store.RestoreGuardRow{Lineage: lineage, Gen: gen, At: time.Unix(1_800_000_000, 0)}
}

// TestJudge is every case of the design's table (G87). Each line is one
// mutation's catch: the cases on either side of each comparison are here.
func TestJudge(t *testing.T) {
	marked := row("L", 5)
	marked.Marked = true
	unnamed := &store.RestoreGuardRow{Marked: false}
	for _, c := range []struct {
		name   string
		row    *store.RestoreGuardRow
		st     *State
		usable bool
		fresh  bool
		want   bool
		reason string
	}{
		{"a fresh install", nil, nil, true, true, false, ""},
		{"the first start after the upgrade", nil, nil, true, false, false, ""},
		{"an ordinary restart", row("L", 5), &State{Lineage: "L", Gen: 5}, true, false, false, ""},
		{"a crash between the two writes", row("L", 6), &State{Lineage: "L", Gen: 5}, true, false, false, ""},
		{"an in-place restore", row("L", 4), &State{Lineage: "L", Gen: 5}, true, false, true, ReasonBehind},
		{"a restore of a backup from before the guard", nil, &State{Lineage: "L", Gen: 5}, true, false, true, ReasonOlder},
		{"a marked database from before the guard, settled without a directory", unnamed, &State{Lineage: "L", Gen: 5}, true, false, true, ReasonOlder},
		{"a host rebuilt, restored before the first start", row("L", 4), nil, true, false, true, ReasonGuardEmpty},
		{"a host rebuilt, restored after the first start", row("L", 400), &State{Lineage: "M", Gen: 3}, true, false, true, ReasonLineage},
		{"the database deleted and the guard kept", nil, &State{Lineage: "L", Gen: 5}, true, true, false, ""},
		{"marked by -after-restore", marked, &State{Lineage: "L", Gen: 5}, true, false, true, ReasonMarked},
		{"marked, with no directory", marked, nil, false, false, true, ReasonMarked},
		{"no directory, not marked", row("L", 1), nil, false, false, false, ""},
		{"a directory added to a database without a guard", unnamed, nil, true, false, false, ""},
		{"a start that stopped after setting up the directory", nil, &State{Lineage: "L", Gen: 0}, true, false, false, ""},
		{"the same, on a database marked once without a directory", unnamed, &State{Lineage: "L", Gen: 0}, true, false, false, ""},
		{"a database without a guard under a directory past its setup", nil, &State{Lineage: "L", Gen: 1}, true, false, true, ReasonOlder},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := judge(c.row, c.st, c.usable, c.fresh)
			if v.Restored != c.want || v.Reason != c.reason {
				t.Errorf("judge = %v (%q), want %v (%q)", v.Restored, v.Reason, c.want, c.reason)
			}
		})
	}
}

// TestSelectEntries: the entries made again are those of the database's
// lineage from its generation on, all of the guard's when the database has
// no guard, and none when the ledger does not reach back.
func TestSelectEntries(t *testing.T) {
	entries := []Entry{
		{Lineage: "L", Gen: 2, Kind: KindGuest},
		{Lineage: "L", Gen: 3, Kind: KindMember},
		{Lineage: "L", Gen: 4, Kind: KindPasskey},
		{Lineage: "L", Gen: 5, Kind: KindCard},
		{Lineage: "M", Gen: 9, Kind: KindGroup},
	}
	kinds := func(es []Entry) string {
		var k []string
		for _, e := range es {
			k = append(k, e.Kind)
		}
		return strings.Join(k, ",")
	}
	for _, c := range []struct {
		name string
		row  *store.RestoreGuardRow
		st   *State
		want string
	}{
		{"from the database's generation on", row("L", 4), &State{Lineage: "L", Gen: 6}, "passkey,card"},
		{"the database has no guard", nil, &State{Lineage: "L", Gen: 6}, "guest,member,passkey,card"},
		{"another lineage", row("N", 1), &State{Lineage: "L", Gen: 6}, ""},
		{"an empty guard directory, by the database's lineage", row("L", 1), nil, "guest,member,passkey,card"},
	} {
		v := judge(c.row, c.st, true, false)
		if got := kinds(selectEntries(entries, v)); got != c.want {
			t.Errorf("%s: %q, want %q (known %v)", c.name, got, c.want, v.Known)
		}
	}
}

// env is a gateway's database and guard directory, started and stopped as a
// gateway would be.
type env struct {
	t      *testing.T
	dbPath string
	dir    string
	st     *store.SQLite
	g      *Guard
	clock  time.Time
	// kr seals the ledger's lines, when set.
	kr *secretbox.Keyring
}

func (e *env) openFn() func(string) (string, error) {
	if e.kr == nil {
		return nil
	}
	return e.kr.Open
}

func newEnv(t *testing.T) *env {
	base, err := os.MkdirTemp("", "restoreguard")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	dir := filepath.Join(base, "guard")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, dbPath: filepath.Join(base, "auth.db"), dir: dir, clock: time.Now().Truncate(time.Second)}
}

func (e *env) now() time.Time { return e.clock }

// start opens the database and the guard and checks; a start that is not a
// restore settles at once.
func (e *env) start() (Verdict, []Entry) {
	e.t.Helper()
	if e.st == nil {
		st, err := store.OpenSQLite(e.dbPath)
		if err != nil {
			e.t.Fatal(err)
		}
		e.st = st
	}
	e.g = Open(e.dir, e.st, e.now)
	if e.kr != nil {
		e.g.SetKeyring(e.kr.Seal, e.kr.Open)
	}
	v, entries, err := e.g.Check(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	if !v.Restored {
		if err := e.g.Settle(context.Background(), time.Time{}); err != nil {
			e.t.Fatal(err)
		}
	}
	return v, entries
}

// stop is an orderly stop.
func (e *env) stop() {
	e.t.Helper()
	if err := e.g.Advance(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	e.st.Close()
	e.st = nil
}

// backup copies the database as restic would, live.
func (e *env) backup() string {
	e.t.Helper()
	path := filepath.Join(filepath.Dir(e.dbPath), fmt.Sprintf("backup-%d.db", time.Now().UnixNano()))
	db, err := sql.Open("sqlite", "file:"+e.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		e.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`VACUUM INTO ?`, path); err != nil {
		e.t.Fatal(err)
	}
	return path
}

// putBack stops the gateway and puts a backup in place of the database.
func (e *env) putBack(path string) {
	e.t.Helper()
	if e.st != nil {
		e.stop()
	}
	for _, s := range []string{"", "-wal", "-shm"} {
		os.Remove(e.dbPath + s)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(e.dbPath, data, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func TestFreshInstallAndRestartsAreNotRestores(t *testing.T) {
	e := newEnv(t)
	if v, _ := e.start(); v.Restored {
		t.Fatalf("a fresh install was taken for a restore: %s", v.Reason)
	}
	for i, gap := range []time.Duration{time.Second, time.Minute, 7 * time.Hour, 9 * 24 * time.Hour} {
		e.stop()
		e.clock = e.clock.Add(gap)
		if v, _ := e.start(); v.Restored {
			t.Fatalf("restart %d, after %s down, was taken for a restore: %s", i, gap, v.Reason)
		}
	}
	// A crash: no orderly stop, so the generation does not move.
	e.st.Close()
	e.st = nil
	e.clock = e.clock.Add(3 * time.Hour)
	if v, _ := e.start(); v.Restored {
		t.Fatalf("a start after a crash was taken for a restore: %s", v.Reason)
	}
	// The ticks of a running gateway.
	for range 3 {
		e.clock = e.clock.Add(time.Minute)
		if v, err := e.g.Tick(context.Background()); err != nil || v.Restored {
			t.Fatalf("a tick: %v %v", v, err)
		}
	}
}

func TestRestoreIsDetected(t *testing.T) {
	e := newEnv(t)
	e.start()
	path := e.backup()
	// A minute later, the gateway moves on, and is then restored.
	e.clock = e.clock.Add(time.Minute)
	if _, err := e.g.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.putBack(path)
	v, _ := e.start()
	if !v.Restored || v.Reason != ReasonBehind || !v.Known {
		t.Fatalf("the restore was not found: %+v", v)
	}
	// Until the response is settled, every start finds it again.
	e.st.Close()
	e.st = nil
	if v, _ := e.start(); !v.Restored {
		t.Fatal("a start that stopped before settling did not find the restore again")
	}
	if err := e.g.Settle(context.Background(), e.clock); err != nil {
		t.Fatal(err)
	}
	e.stop()
	if v, _ := e.start(); v.Restored {
		t.Fatalf("the restore was found again after it was settled: %s", v.Reason)
	}
	got, ok, err := e.st.RestoreGuard(context.Background())
	if err != nil || !ok || !got.RestoredAt.Equal(e.clock) {
		t.Errorf("the restore's time was not recorded: %+v %v %v", got, ok, err)
	}
}

// A backup taken within the minute before an orderly stop is told apart by
// the stop's move.
func TestOrderlyStopMovesTheGeneration(t *testing.T) {
	e := newEnv(t)
	e.start()
	path := e.backup()
	e.putBack(path) // stops, in order, first
	if v, _ := e.start(); !v.Restored {
		t.Fatal("a backup from just before an orderly stop was not taken for a restore")
	}
}

func TestHostRebuildIsDetected(t *testing.T) {
	e := newEnv(t)
	e.start()
	path := e.backup()
	e.stop()

	// The guard volume is lost with the host; the database is restored
	// before the first start.
	rebuilt := newEnv(t)
	rebuilt.putBack(path)
	if v, _ := rebuilt.start(); !v.Restored || v.Reason != ReasonGuardEmpty || v.Known {
		t.Fatalf("a restore onto a rebuilt host was not found: %+v", v)
	}

	// The same, but the gateway first started on an empty database.
	again := newEnv(t)
	if v, _ := again.start(); v.Restored {
		t.Fatal("the rebuilt host's first start was taken for a restore")
	}
	again.putBack(path)
	if v, _ := again.start(); !v.Restored || v.Reason != ReasonLineage {
		t.Fatalf("a restore after the rebuilt host's first start was not found: %+v", v)
	}
}

func TestMarkerIsARestore(t *testing.T) {
	for _, withDir := range []bool{true, false} {
		e := newEnv(t)
		if !withDir {
			e.dir = ""
		}
		e.start()
		if err := e.st.MarkRestored(context.Background()); err != nil {
			t.Fatal(err)
		}
		// A running gateway finds it at its next tick.
		if v, err := e.g.Tick(context.Background()); err != nil || !v.Restored || v.Reason != ReasonMarked {
			t.Fatalf("dir %v: the tick did not find the marker: %+v %v", withDir, v, err)
		}
		e.st.Close()
		e.st = nil
		if v, _ := e.start(); !v.Restored || v.Reason != ReasonMarked {
			t.Fatalf("dir %v: the start did not find the marker: %+v", withDir, v)
		}
		if err := e.g.Settle(context.Background(), e.clock); err != nil {
			t.Fatal(err)
		}
		if v, _ := e.start(); v.Restored {
			t.Fatalf("dir %v: the marker was not cleared", withDir)
		}
	}
}

// A database replaced under a running gateway is found by the tick, and
// never has its guard overwritten.
func TestTickFindsADatabaseReplacedWhileRunning(t *testing.T) {
	e := newEnv(t)
	e.start()
	cur, _, err := e.st.RestoreGuard(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	older := cur
	older.Gen--
	if ok, err := e.st.SwapRestoreGuard(context.Background(), &cur, older); err != nil || !ok {
		t.Fatal(err)
	}
	v, err := e.g.Tick(context.Background())
	if err != nil || !v.Restored || v.Reason != ReasonBehind {
		t.Fatalf("the tick did not find the replaced database: %+v %v", v, err)
	}
	if got, _, _ := e.st.RestoreGuard(context.Background()); got.Gen != older.Gen {
		t.Errorf("the tick wrote over the replaced database's guard")
	}
	// An Advance from the old row is refused.
	if err := e.g.Advance(context.Background()); err != ErrChanged {
		t.Errorf("Advance = %v, want ErrChanged", err)
	}
}

// The directory lags the database after a failed write, and is caught up
// before the generation moves again, so a restore is still found.
func TestDirectoryCatchesUp(t *testing.T) {
	e := newEnv(t)
	e.start()
	os.Chmod(e.dir, 0o500)
	err := e.g.Advance(context.Background())
	os.Chmod(e.dir, 0o700)
	if err == nil {
		t.Skip("the directory could still be written (running as root)")
	}
	if v, _ := e.start(); v.Restored {
		t.Fatal("the database ahead of the directory was taken for a restore")
	}
	path := e.backup()
	if err := e.g.Advance(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.putBack(path)
	if v, _ := e.start(); !v.Restored {
		t.Fatal("a restore after the directory caught up was not found")
	}
}

func TestUnusableDirectoryNeverStopsAStart(t *testing.T) {
	e := newEnv(t)
	e.dir = filepath.Join(e.dir, "missing")
	if v, _ := e.start(); v.Restored {
		t.Fatal("a missing directory was taken for a restore")
	}
	if e.g.usable() {
		t.Fatal("a missing directory was taken as usable")
	}
	// A removal records nothing, and does not fail.
	if err := e.g.Revoke(context.Background(), func() ([]Removal, error) { return one(KindMember, "ward", "a@example.com"), nil }, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	bad := newEnv(t)
	if err := os.WriteFile(filepath.Join(bad.dir, stateFile), []byte("nonsense"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, _ := bad.start(); v.Restored || bad.g.usable() {
		t.Fatalf("an unreadable guard was used, or taken for a restore: %+v", v)
	}
}

func TestLedgerSkipsBadLinesAndPrunes(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	old := Entry{Lineage: "L", Gen: 1, At: now.Add(-401 * 24 * time.Hour).Unix(), Kind: KindMember, Args: []string{"a", "b"}}
	recent := Entry{Lineage: "L", Gen: 2, At: now.Unix(), Kind: KindGroup, Args: []string{"g"}}
	for _, e := range []Entry{old, recent} {
		if err := appendLedger(dir, e); err != nil {
			t.Fatal(err)
		}
	}
	f, _ := os.OpenFile(ledgerPath(dir), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"l":"L","g":3,"t"`)
	f.Close()
	got, bad, err := readLedger(dir)
	if err != nil || len(got) != 2 || bad != 1 {
		t.Fatalf("read %d entries and %d bad lines: %v", len(got), bad, err)
	}
	if err := pruneLedger(dir, now); err != nil {
		t.Fatal(err)
	}
	got, bad, _ = readLedger(dir)
	if len(got) != 1 || got[0].Kind != KindGroup || bad != 0 {
		t.Fatalf("after pruning: %+v, %d bad", got, bad)
	}
	if fi, _ := os.Stat(ledgerPath(dir)); fi.Mode().Perm() != 0o600 {
		t.Errorf("the ledger's mode is %v", fi.Mode().Perm())
	}
}

// failWrites makes the generation file's writes fail from the nth on (1:
// every one).
func failWrites(t *testing.T, from int) {
	t.Helper()
	n := 0
	writeStateFile = func(dir string, st State) error {
		n++
		if n >= from {
			return errors.New("the disk refused the write")
		}
		return writeState(dir, st)
	}
	t.Cleanup(func() { writeStateFile = writeState })
}

// TestFirstDirectoryWriteFailureIsNotARestore: when the first write to the
// directory fails, the database is left without a guard, so neither the
// running gateway's check nor any later start signs everyone out.
func TestFirstDirectoryWriteFailureIsNotARestore(t *testing.T) {
	e := newEnv(t)
	st, err := store.OpenSQLite(e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	e.st = st
	failWrites(t, 1)
	e.g = Open(e.dir, e.st, e.now)
	if v, _, err := e.g.Check(context.Background()); err != nil || v.Restored {
		t.Fatalf("check: %+v %v", v, err)
	}
	if err := e.g.Settle(context.Background(), time.Time{}); err == nil {
		t.Fatal("the failed write was not reported")
	}
	if _, ok, _ := e.st.RestoreGuard(context.Background()); ok {
		t.Fatal("the database was given a guard that the directory lacks")
	}
	for range 3 {
		// The write fails again and is reported; it is never a restore.
		if v, _ := e.g.Tick(context.Background()); v.Restored {
			t.Fatalf("a tick after the failed write: %+v", v)
		}
	}
	// Restarts while the directory still cannot be written.
	for range 2 {
		e.st.Close()
		if e.st, err = store.OpenSQLite(e.dbPath); err != nil {
			t.Fatal(err)
		}
		e.g = Open(e.dir, e.st, e.now)
		if v, _, err := e.g.Check(context.Background()); err != nil || v.Restored {
			t.Fatalf("a restart after the failed write: %+v %v", v, err)
		}
		e.g.Settle(context.Background(), time.Time{})
	}
}

// TestCrashBetweenTheFirstWritesIsNotARestore: the directory set up, the
// database given its guard, and the directory's second write lost (a crash,
// or a write that fails): neither the check nor the next start is a restore.
func TestCrashBetweenTheFirstWritesIsNotARestore(t *testing.T) {
	e := newEnv(t)
	st, err := store.OpenSQLite(e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	e.st = st
	failWrites(t, 2)
	e.g = Open(e.dir, e.st, e.now)
	if _, _, err := e.g.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := e.g.Settle(context.Background(), time.Time{}); err == nil {
		t.Fatal("the failed second write was not reported")
	}
	if v, _ := e.g.Tick(context.Background()); v.Restored {
		t.Fatalf("a tick with the directory behind: %+v", v)
	}
	// The crash: nothing more is written, and the disk recovers.
	writeStateFile = writeState
	e.st.Close()
	e.st = nil
	if v, _ := e.start(); v.Restored {
		t.Fatalf("the start after the crash was taken for a restore: %s", v.Reason)
	}
}

// TestRevokeHoldsTheGeneration: while a removal is under way, the minute's
// check waits, so the removal's entry is never made under a generation that
// a backup taken before the change could hold with the change missing.
func TestRevokeHoldsTheGeneration(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	before, _, _ := e.st.RestoreGuard(ctx)
	inside, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- e.g.Revoke(ctx, func() ([]Removal, error) {
			return one(KindMember, "ward", "mo@example.com"), nil
		}, func() error {
			close(inside)
			<-release
			return nil
		})
	}()
	<-inside
	ticked := make(chan struct{})
	go func() {
		e.g.Tick(ctx)
		close(ticked)
	}()
	select {
	case <-ticked:
		t.Fatal("the check moved the generation during a removal")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	<-ticked
	entries := removalsIn(t, e.dir)
	if len(entries) != 1 || entries[0].Gen != before.Gen {
		t.Fatalf("the entry was made under generation %v, want %d", entries, before.Gen)
	}
	after, _, _ := e.st.RestoreGuard(ctx)
	if after.Gen != before.Gen+2 {
		t.Errorf("generation %d after the removal and the check, want %d", after.Gen, before.Gen+2)
	}
}

// A failed removal is not recorded.
func TestFailedRemovalIsNotRecorded(t *testing.T) {
	e := newEnv(t)
	e.start()
	err := e.g.Revoke(context.Background(), func() ([]Removal, error) {
		return one(KindMember, "ward", "mo@example.com"), nil
	}, func() error { return errors.New("refused") })
	if err == nil {
		t.Fatal("the failure was lost")
	}
	// The intent was written before the change, and voided after it failed.
	all := removalsIn(t, e.dir)
	if len(all) != 2 || all[0].Kind != KindMember || all[1].Kind != KindVoid || all[1].Args[0] != strconv.FormatInt(all[0].Seq, 10) {
		t.Fatalf("the ledger: %+v", all)
	}
	row, _, _ := e.st.RestoreGuard(context.Background())
	if got := selectEntries(all, judge(&store.RestoreGuardRow{Lineage: row.Lineage, Gen: 0}, nil, true, false)); len(got) != 0 {
		t.Errorf("a voided removal would be made again: %+v", got)
	}
}

func TestOverLongLedgerLineIsSkipped(t *testing.T) {
	dir := t.TempDir()
	long := `{"l":"L","g":1,"t":1,"k":"member","a":["` + strings.Repeat("x", 2<<20) + `"]` // no closing brace
	for _, d := range []string{dir} {
		if err := os.MkdirAll(filepath.Dir(ledgerPath(d)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(ledgerPath(dir), []byte(long+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := appendLedger(dir, Entry{Lineage: "L", Gen: 2, At: time.Now().Unix(), Kind: KindGroup, Args: []string{"g"}}); err != nil {
		t.Fatal(err)
	}
	got, bad, err := readLedger(dir)
	if err != nil || len(got) != 1 || bad != 1 {
		t.Fatalf("read %d entries, %d bad: %v", len(got), bad, err)
	}
	e := newEnv(t)
	if err := os.MkdirAll(filepath.Dir(ledgerPath(e.dir)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledgerPath(e.dir), []byte(long+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.start()
	if !e.g.usable() {
		t.Errorf("an over-long line switched the guard off: %v", e.g.Problem())
	}
}

// A corrupt generation file is a problem that -check-config and
// -check-revocations report, not a guard that quietly stops.
func TestCorruptGenerationFileIsReported(t *testing.T) {
	e := newEnv(t)
	e.start()
	e.stop()
	if err := os.WriteFile(filepath.Join(e.dir, stateFile), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckDir(e.dir); err == nil {
		t.Error("CheckDir passed a corrupt generation file")
	}
	r, err := Inspect(e.dir, e.dbPath, e.openFn())
	if err != nil || r.Holds {
		t.Errorf("Inspect held with a corrupt generation file: %v\n%s", err, strings.Join(r.Lines, "\n"))
	}
	g := Open(e.dir, nil, e.now)
	if g.Problem() == nil {
		t.Error("Open used a corrupt generation file")
	}
}

// TestGuardRefusesADirectoryThatIsNotAMount: a RESTORE_GUARD_DIR that is a
// plain directory in the container's own layer is refused, so a recreate
// cannot empty it and sign everyone out.
func TestGuardRefusesADirectoryThatIsNotAMount(t *testing.T) {
	RequireMountPoint = true
	t.Cleanup(func() { RequireMountPoint = false })
	e := newEnv(t)
	if v, _ := e.start(); v.Restored {
		t.Fatal("a refused directory was taken for a restore")
	}
	if !errors.Is(e.g.Problem(), errNotMounted) {
		t.Fatalf("Problem = %v, want errNotMounted", e.g.Problem())
	}
	if !errors.Is(CheckDir(e.dir), errNotMounted) {
		t.Error("CheckDir passed a directory that is not a mount point")
	}
	if !isMountPoint("/dev") {
		t.Error("/dev was not taken for a mount point")
	}
}

// removalsIn is the ledger's entries in dir, read in clear, without its
// checkpoints.
func removalsIn(t *testing.T, dir string) []Entry {
	t.Helper()
	raw, _, err := readLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []Entry
	for _, e := range raw {
		if e.Kind != KindCheckpoint {
			out = append(out, e)
		}
	}
	return out
}
