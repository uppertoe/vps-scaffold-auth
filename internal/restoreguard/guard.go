// Package restoreguard detects a restore of the gateway's database from a
// backup, and keeps a ledger of removals that a restore cannot reach.
//
// A restore brings back everything revoked after the backup was taken
// (G84). The gateway keeps a lineage and a generation both in the database
// (store.RestoreGuardRow) and in a directory the backups leave out
// (RESTORE_GUARD_DIR, a volume of its own). The generation moves at every
// start, every minute, at every orderly shutdown and after every recorded
// removal, so a restored database is behind the directory, or of another
// lineage, or has a guard the directory lacks. The platform's restore can
// also mark the database (-after-restore). judge makes the decision; the
// server responds to it (internal/server/restore.go).
//
// Every removal the blanket response cannot cover (a passkey, a card, an
// authenticator, a role, a list membership) is appended to the ledger in the
// same directory before it is made, and the entries made since the backup
// are made again after a restore. design: docs/security-assumptions.md, G87.
package restoreguard

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/logsafe"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// DB is the store as the guard uses it: the gateway's store, and the guard's
// own row.
type DB interface {
	store.Store
	RestoreGuard(ctx context.Context) (store.RestoreGuardRow, bool, error)
	SwapRestoreGuard(ctx context.Context, old *store.RestoreGuardRow, next store.RestoreGuardRow) (bool, error)
	Created() bool
	VoidOutstanding(ctx context.Context, now time.Time) (store.Voided, error)
	MarkIncomplete(ctx context.Context, at time.Time, gen int64) error
}

// State is the guard's copy outside the backups.
type State struct {
	Lineage string
	Gen     int64
	// IncSince and IncGen mark the record incomplete (Guard.incomplete):
	// zero when it is not.
	IncSince int64
	IncGen   int64
}

// Verdict is judge's decision.
type Verdict struct {
	Restored bool
	Reason   string // one of the Reason constants, when Restored
	// Known is set when the ledger holds a record of the restored
	// database's lineage; the entries to make again are then those of
	// Lineage from From on, all of Lineage's when All
	// is set, or, with Since set, those of Lineage written at or after it.
	Known   bool
	Lineage string
	From    int64
	All     bool
	Since   time.Time
	// ReachesTo is the time of the ledger's newest record of that lineage,
	// and Partial is set when the ledger came from elsewhere (a host
	// rebuilt, its ledger put back from the platform's copy), so that it
	// may stop short of the moment the old host was lost.
	ReachesTo time.Time
	Partial   bool
	// ReachSeq is the number of the last line of the unbroken run the
	// record reaches to; the removals counted as "recorded up to" are those
	// numbered no higher, and written no later than ReachesTo.
	ReachSeq int64
	// BackupAt is when the restored database's guard was last written,
	// when it has one: within a minute of when the backup was taken.
	BackupAt time.Time
}

// judge decides whether the database is a restore. row is the database's
// guard (nil: none), st the directory's (nil: empty), usable whether the
// directory is set and can be used, and fresh whether this start made the
// database. Every doubtful case is taken as a restore, which costs a
// sign-in; a fresh install, an upgrade and an ordinary restart, after an
// outage of any length, are not.
func judge(row *store.RestoreGuardRow, st *State, usable, fresh bool) Verdict {
	v := Verdict{}
	if row != nil && !row.At.IsZero() {
		v.BackupAt = row.At
	}
	// The entries to make again are chosen by the restored database's own
	// guard, whatever the directory holds: the directory of a rebuilt host
	// is new, and its ledger may have been put back from elsewhere.
	if usable {
		switch {
		case row != nil && row.Lineage != "":
			v.Known, v.Lineage, v.From = true, row.Lineage, row.Gen
		case st != nil:
			v.Known, v.Lineage, v.All = true, st.Lineage, true
		}
	}
	switch {
	case row != nil && row.Marked:
		v.Restored, v.Reason = true, ReasonMarked
	case !usable:
	case st == nil:
		if row != nil && row.Lineage != "" {
			v.Restored, v.Reason = true, ReasonGuardEmpty
		}
	case st.Gen == 0 && (row == nil || row.Lineage == ""):
		// The directory was set up, and the database's guard was never
		// written after it (Settle writes the directory first): a start
		// that stopped in between, not a restore.
	case row == nil:
		if !fresh {
			v.Restored, v.Reason = true, ReasonOlder
		}
	case row.Lineage == "":
		v.Restored, v.Reason = true, ReasonOlder
	case row.Lineage != st.Lineage:
		v.Restored, v.Reason = true, ReasonLineage
	case row.Gen < st.Gen:
		v.Restored, v.Reason = true, ReasonBehind
	}
	return v
}

// selectEntries keeps the entries v says to make again: the removals of
// v's lineage from v.From on (all of them when v.All is set, or, with
// v.Since set, those written at or after it), less the ones a void line
// says failed. A removal is recorded under the database's generation at the
// time (Revoke), so a backup that holds generation From was taken after
// every removal of a lower one.
func selectEntries(entries []Entry, v Verdict) []Entry {
	if !v.Known {
		return nil
	}
	// A void names its intent by number, generation and kind.
	type key struct {
		seq, gen int64
		kind     string
	}
	voided := map[key]bool{}
	for _, e := range entries {
		if e.Kind == KindVoid && e.Lineage == v.Lineage && len(e.Args) == 3 {
			n, err1 := strconv.ParseInt(e.Args[0], 10, 64)
			gen, err2 := strconv.ParseInt(e.Args[1], 10, 64)
			if err1 == nil && err2 == nil {
				voided[key{n, gen, e.Args[2]}] = true
			}
		}
	}
	var out []Entry
	for _, e := range entries {
		if e.Kind == KindCheckpoint || e.Kind == KindVoid || e.Lineage != v.Lineage || voided[key{e.Seq, e.Gen, e.Kind}] {
			continue
		}
		switch {
		case !v.Since.IsZero():
			if e.At >= v.Since.Unix() {
				out = append(out, e)
			}
		case v.All || e.Gen >= v.From:
			out = append(out, e)
		}
	}
	return out
}

// reach is how far the ledger provably reaches for lineage: the time of
// the last line of the unbroken run of its numbers from the lowest one
// opened, and whether a line is missing or unreadable after it (a number
// that the opened lines skip, or one an unopened line carries in clear).
func reach(opened, raw []Entry, lineage string) (time.Time, int64, bool) {
	have := map[int64]Entry{}
	lowest := int64(-1)
	for _, e := range opened {
		if e.Lineage != lineage || e.Seq <= 0 {
			continue
		}
		have[e.Seq] = e
		if lowest < 0 || e.Seq < lowest {
			lowest = e.Seq
		}
	}
	if lowest < 0 {
		return time.Time{}, 0, false
	}
	last := lowest
	for {
		if _, ok := have[last+1]; !ok {
			break
		}
		last++
	}
	highest := last
	for _, e := range append(append([]Entry{}, opened...), raw...) {
		if e.Lineage == lineage && e.Seq > highest {
			highest = e.Seq
		}
	}
	return time.Unix(have[last].At, 0), last, highest > last
}

// UpTo counts the entries a partial record reaches to: those numbered no
// higher than the end of its unbroken run, and written no later than it
// reaches. The rest are made again all the same, since a replay only ever
// removes, but they are not counted as recorded up to then.
func UpTo(entries []Entry, v Verdict) int {
	n := 0
	for _, e := range entries {
		if e.Seq <= v.ReachSeq && e.At <= v.ReachesTo.Unix() {
			n++
		}
	}
	return n
}

// ErrChanged means the database's guard changed under the gateway: it was
// replaced, or marked, since the guard last read it.
var ErrChanged = errors.New("restore guard: the database's guard has changed")

// Guard is the restore guard of one running gateway.
type Guard struct {
	dir    string
	db     DB
	now    func() time.Time
	dirErr error

	// secretID names an authenticator secret in the ledger (SetSecretID).
	secretID func(sealed string) string
	// seal and open are the gateway's at-rest keys, for the ledger's lines
	// (SetKeyring).
	seal, open func(string) (string, error)
	// checkpointed is when the last checkpoint was written.
	checkpointed time.Time
	// inc marks the record incomplete: a removal was made that the ledger
	// could not record (State.IncSince, IncGen).
	inc State
	// lastSeq caches the ledger's highest number for each lineage, valid
	// while the file keeps cachedSize and cachedMod.
	lastSeq    map[string]int64
	cachedSize int64
	cachedMod  time.Time

	// mu is held across a removal and its entry (Revoke), and by every
	// move of the generation, so none comes between them.
	mu    sync.Mutex
	st    *State                 // the directory's copy; nil when empty or unusable
	row   *store.RestoreGuardRow // the database's row as last read or written
	stale bool                   // the directory lags the database by one write
}

// RequireMountPoint refuses a RESTORE_GUARD_DIR that is not a mount point of
// its own. A compose file that sets the setting without mounting the volume
// would otherwise keep the directory in the container's own layer, which a
// recreate empties, so that every recreate would sign everyone out. Tests,
// whose directories are not mount points, turn it off.
var RequireMountPoint = true

// errNotMounted is the refusal of a directory that is not a mount point.
var errNotMounted = errors.New("RESTORE_GUARD_DIR is not a mount point of its own, so a recreate of the container would empty it; mount the guard's volume there")

// CheckDir checks the guard directory as Open would, without writing: that
// it is a mount point (RequireMountPoint), that its generation file can be
// read, and that its ledger can be read. -check-config and
// -check-revocations report its error as a problem.
func CheckDir(dir string) error {
	if dir == "" {
		return nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if RequireMountPoint && !isMountPoint(dir) {
		return errNotMounted
	}
	if _, err := readState(dir); err != nil {
		return err
	}
	_, _, err = readLedger(dir)
	return err
}

// isMountPoint reports whether dir is on another device than its parent,
// or is listed as a mount point in /proc/self/mountinfo (a bind mount from
// the same file system).
func isMountPoint(dir string) bool {
	// A symbolic link is followed first: a link to a mount point is one, and
	// a link from a mount to a plain directory is not.
	abs, err := filepath.EvalSymlinks(dir)
	if err == nil {
		abs, err = filepath.Abs(abs)
	}
	if err != nil {
		return false
	}
	var a, b syscall.Stat_t
	if syscall.Stat(abs, &a) == nil && syscall.Stat(filepath.Dir(abs), &b) == nil && a.Dev != b.Dev {
		return true
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 4 && f[4] == abs {
			return true
		}
	}
	return false
}

// Problem is why the guard directory cannot be used, or nil.
func (g *Guard) Problem() error {
	if g.dir == "" {
		return nil
	}
	return g.dirErr
}

// SetKeyring sets the keys the ledger's lines are sealed and opened with:
// the gateway's at-rest keyring, which a rebuilt host has from the server's
// secrets.
func (g *Guard) SetKeyring(seal, open func(string) (string, error)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.seal, g.open = seal, open
}

// ledger reads the ledger and opens its lines; raw is every line as read.
func (g *Guard) ledger() (opened, raw []Entry, bad int, err error) {
	raw, bad, err = readLedger(g.dir)
	if err != nil {
		return nil, nil, 0, err
	}
	opened, unopened := openEntries(raw, g.open)
	return opened, raw, bad + unopened, nil
}

// ResealLedger seals again, under the current key, every ledger line that
// opens only with the previous key, before a key rotation retires that key
// (main calls it before the server's start). openWhich opens a line and
// reports whether the current key did.
func (g *Guard) ResealLedger(openWhich func(string) (string, bool, error)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.usable() || g.seal == nil {
		return
	}
	defer g.fileLock()()
	g.lastSeq = nil
	n, err := resealLedger(g.dir, openWhich, g.seal)
	if err != nil {
		slog.Error(LogRecord, "kind", "reseal", "err", logsafe.Err(err))
		return
	}
	if n > 0 {
		slog.Info(LogResealed, "lines", n)
	}
}

// HasKeys reports whether the ledger's keys are set.
func (g *Guard) HasKeys() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.seal != nil
}

// fileLock takes the ledger's lock file, shared by every process on the
// guard directory (the gateway and a command beside it), for the length of
// one operation: numbering and appending a line, a removal with its intent,
// change and move of the generation, a move of the generation, a prune and a
// re-seal. Callers hold g.mu. It returns the release; without a usable
// directory, or when the lock cannot be taken (logged), it is a no-op.
func (g *Guard) fileLock() func() {
	if !g.usable() {
		return func() {}
	}
	ld := filepath.Join(g.dir, ledgerDir)
	if err := os.MkdirAll(ld, 0o700); err != nil {
		slog.Error(LogRecord, "kind", "lock", "err", logsafe.Err(err))
		return func() {}
	}
	f, err := os.OpenFile(filepath.Join(ld, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		slog.Error(LogRecord, "kind", "lock", "err", logsafe.Err(err))
		return func() {}
	}
	// Bounded, so that a command stalled while holding the lock can never
	// hang the gateway's removals or its shutdown: past fileLockWait the
	// operation goes on without the lock, logged.
	deadline := time.Now().Add(fileLockWait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			f.Close()
			slog.Error(LogRecord, "kind", "lock", "err", logsafe.Err(err))
			return func() {}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return func() { f.Close() }
}

// fileLockWait bounds the wait for the ledger's file lock.
var fileLockWait = 10 * time.Second

// appendLocked numbers e as the next line of its lineage, seals it when the
// keys are set, and appends it, synced. The caller holds the file lock, so
// the number is the next whichever process writes. The highest numbers are
// cached, and the file is read again only when its size or time has changed
// since this guard last saw it. It returns the number given.
func (g *Guard) appendLocked(e Entry) (int64, error) {
	path := ledgerPath(g.dir)
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		g.lastSeq, g.cachedSize, g.cachedMod = map[string]int64{}, 0, time.Time{}
	case err != nil:
		return 0, err
	case g.lastSeq == nil || fi.Size() != g.cachedSize || !fi.ModTime().Equal(g.cachedMod):
		raw, _, err := readLedger(g.dir)
		if err != nil {
			return 0, err
		}
		g.lastSeq = map[string]int64{}
		for _, x := range raw {
			if x.Seq > g.lastSeq[x.Lineage] {
				g.lastSeq[x.Lineage] = x.Seq
			}
		}
	}
	e.Seq = g.lastSeq[e.Lineage] + 1
	seq := e.Seq
	if g.seal != nil {
		var err error
		if e, err = sealEntry(e, g.seal); err != nil {
			return 0, err
		}
	}
	if err := appendLedger(g.dir, e); err != nil {
		g.lastSeq = nil
		return 0, err
	}
	g.lastSeq[e.Lineage] = seq
	if fi, err := os.Stat(path); err == nil {
		g.cachedSize, g.cachedMod = fi.Size(), fi.ModTime()
	} else {
		g.lastSeq = nil
	}
	return seq, nil
}

// checkpointEvery is how often a checkpoint is written while the gateway
// runs.
const checkpointEvery = time.Hour

// checkpointLocked writes a checkpoint at the database's guard, which tells
// a rebuilt host how far a copy of the ledger reaches.
func (g *Guard) checkpointLocked() {
	if !g.usable() || g.row == nil || g.row.Lineage == "" {
		return
	}
	now := g.now()
	if _, err := g.appendLocked(Entry{Lineage: g.row.Lineage, Gen: g.row.Gen, At: now.Unix(), Kind: KindCheckpoint}); err != nil {
		slog.Error(LogRecord, "kind", KindCheckpoint, "err", logsafe.Err(err))
		return
	}
	g.checkpointed = now
}

// SetSecretID sets how the ledger names an authenticator secret, from its
// sealed value; the server names it by a hash of the opened secret, which a
// re-seal does not change (SecretIDWith).
func (g *Guard) SetSecretID(f func(sealed string) string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.secretID = f
}

func (g *Guard) idOf(sealed string) string {
	if g.secretID != nil {
		return g.secretID(sealed)
	}
	return sealedID(sealed)
}

func sealedID(sealed string) string {
	h := sha256.Sum256([]byte(sealed))
	return "s:" + hex.EncodeToString(h[:16])
}

// SecretIDWith names a secret by a hash of its opened value, so that the
// same secret sealed again, as a key rotation does, keeps its name. A value
// open cannot open is named by its sealed value.
func SecretIDWith(open func(sealed string) (string, error)) func(string) string {
	return func(sealed string) string {
		plain, err := open(sealed)
		if err != nil {
			return sealedID(sealed)
		}
		h := sha256.Sum256([]byte(plain))
		return "p:" + hex.EncodeToString(h[:16])
	}
}

// Open sets up the guard over db, with dir the guard directory ("" when
// RESTORE_GUARD_DIR is not set). It never fails: a directory that cannot be
// used is logged, and the guard then relies on the marker alone.
func Open(dir string, db DB, now func() time.Time) *Guard {
	registryFrozen.Store(true)
	g := &Guard{dir: dir, db: db, now: now}
	if dir == "" {
		slog.Warn(LogOff)
		return g
	}
	var st *State
	var err error
	if RequireMountPoint && !isMountPoint(dir) {
		err = errNotMounted
	}
	if err == nil {
		st, err = readState(dir)
	}
	if err == nil {
		err = probe(dir)
	}
	if err != nil {
		g.dirErr = err
		slog.Error(LogUnusable, "dir", dir, "err", err)
		return g
	}
	g.st = st
	if st != nil {
		g.inc = State{IncSince: st.IncSince, IncGen: st.IncGen}
	}
	return g
}

func (g *Guard) usable() bool { return g.dir != "" && g.dirErr == nil }

// Prune drops the ledger's entries older than ledgerKeep. Only the gateway's
// start calls it: a command run beside a running gateway must not rewrite a
// file the gateway appends to.
func (g *Guard) Prune() {
	if !g.usable() {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.fileLock()()
	g.lastSeq = nil
	if err := pruneLedger(g.dir, g.now()); err != nil {
		slog.Error(LogUnusable, "dir", g.dir, "err", err)
	}
}

// LoadRow reads the database's guard, for a command that records a removal
// beside a running gateway (-totp-remove, -totp-enroll).
func (g *Guard) LoadRow(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	row, err := g.readRow(ctx)
	g.row = row
	return err
}

// probe checks that dir can be written as the generation file is: a file
// written, synced and renamed into place.
func probe(dir string) error {
	// A name of this process's own, so that a command run beside the
	// gateway never removes the gateway's probe, or the reverse.
	name := fmt.Sprintf(".probe-%d-%s", os.Getpid(), newLineage()[:8])
	if err := writeAtomic(dir, name, []byte("probe\n")); err != nil {
		return err
	}
	return os.Remove(filepath.Join(dir, name))
}

// readState reads the directory's copy: nil when there is none.
func readState(dir string) (*State, error) {
	data, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	bad := fmt.Errorf("%s: not a restore guard", filepath.Join(dir, stateFile))
	f := strings.Fields(string(data))
	if (len(f) != 3 && len(f) != 6) || f[0] != "v1" || f[1] == "" {
		return nil, bad
	}
	n, err := strconv.ParseInt(f[2], 10, 64)
	if err != nil || n < 0 {
		return nil, bad
	}
	st := &State{Lineage: f[1], Gen: n}
	if len(f) == 6 {
		since, err1 := strconv.ParseInt(f[4], 10, 64)
		gen, err2 := strconv.ParseInt(f[5], 10, 64)
		if f[3] != "incomplete" || err1 != nil || err2 != nil {
			return nil, bad
		}
		st.IncSince, st.IncGen = since, gen
	}
	return st, nil
}

func writeState(dir string, st State) error {
	line := fmt.Sprintf("v1 %s %d", st.Lineage, st.Gen)
	if st.IncSince != 0 {
		line += fmt.Sprintf(" incomplete %d %d", st.IncSince, st.IncGen)
	}
	return writeAtomic(dir, stateFile, []byte(line+"\n"))
}

func newLineage() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (g *Guard) readRow(ctx context.Context) (*store.RestoreGuardRow, error) {
	r, ok, err := g.db.RestoreGuard(ctx)
	if err != nil || !ok {
		return nil, err
	}
	return &r, nil
}

// Check reads the database's guard at a start and judges it. When it is a
// restore and the ledger reaches back to the backup, it returns the entries
// to make again. Nothing is written: Settle does that once the response is
// made, so a start that stops part-way responds again at the next.
func (g *Guard) Check(ctx context.Context) (Verdict, []Entry, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	row, err := g.readRow(ctx)
	if err != nil {
		return Verdict{}, nil, err
	}
	g.row = row
	g.mergeIncomplete(row)
	v := judge(row, g.st, g.usable(), g.db.Created())
	if !v.Restored || !g.usable() {
		return v, nil, nil
	}
	entries, raw, bad, err := g.ledger()
	if err != nil {
		// The ledger cannot be read, so it does not reach back.
		slog.Error(LogUnusable, "dir", g.dir, "err", err)
		v.Known = false
		return v, nil, nil
	}
	if bad > 0 {
		slog.Warn(LogSkipped, "lines", bad)
	}
	v = g.scope(ctx, v, row, entries, raw, bad)
	return v, selectEntries(entries, v), nil
}

// scope settles what v's selection reaches. A database with no guard of
// its own, on a host whose directory holds none either (a backup from before
// the guard, restored onto a rebuilt host and marked), is given the entries
// written at or after its newest admin log entry, from the one lineage the
// ledger holds; a ledger of more than one lineage is refused, since nothing
// says which is the database's. The ledger reaches to the end of the
// unbroken run of its lineage's lines, and does not reach at all when it
// holds none. It is partial (the email says how far it reached, and never
// that nothing was removed) when it came from elsewhere (another lineage
// than the directory's own), when a line is missing or unreadable, or when
// any line could not be read or opened.
func (g *Guard) scope(ctx context.Context, v Verdict, row *store.RestoreGuardRow, entries, raw []Entry, bad int) Verdict {
	if !v.Known && (row == nil || row.Lineage == "") {
		lineages := map[string]bool{}
		for _, e := range entries {
			lineages[e.Lineage] = true
		}
		if ev, err := g.db.ListAdminEvents(ctx, 1, 0); err == nil && len(ev) == 1 && len(lineages) == 1 {
			for l := range lineages {
				v.Known, v.Lineage, v.Since = true, l, ev[0].CreatedAt
			}
		}
	}
	if !v.Known {
		return v
	}
	at, last, gap := reach(entries, raw, v.Lineage)
	if at.IsZero() {
		v.Known = false
		return v
	}
	v.ReachesTo, v.ReachSeq = at, last
	v.Partial = g.st == nil || g.st.Lineage != v.Lineage || !v.Since.IsZero() || gap || bad > 0
	// A removal made unrecorded at or after the restored database's
	// generation: the record reaches no further than the first such.
	if g.inc.IncSince != 0 && (row == nil || row.Gen <= g.inc.IncGen) {
		v.Partial = true
		if since := time.Unix(g.inc.IncSince, 0); since.Before(v.ReachesTo) {
			v.ReachesTo = since
		}
	}
	return v
}

// mergeIncomplete takes up a mark of an incomplete record that the
// database holds (a removal made while the directory could not be used),
// keeping the first time and the latest generation.
func (g *Guard) mergeIncomplete(row *store.RestoreGuardRow) {
	if row == nil || row.IncompleteSince.IsZero() {
		return
	}
	if since := row.IncompleteSince.Unix(); g.inc.IncSince == 0 || since < g.inc.IncSince {
		g.inc.IncSince = since
	}
	if row.IncompleteGen > g.inc.IncGen {
		g.inc.IncGen = row.IncompleteGen
	}
}

// markIncompleteLocked records that a removal was made at gen that the
// ledger could not record: in the directory's generation file when it can
// be written, which a restore does not reach, and in the database, which
// can be written when the directory cannot. Each failure is logged.
func (g *Guard) markIncompleteLocked(ctx context.Context, gen int64) {
	now := g.now()
	if g.inc.IncSince == 0 {
		g.inc.IncSince = now.Unix()
	}
	if gen > g.inc.IncGen {
		g.inc.IncGen = gen
	}
	if g.usable() && g.st != nil {
		if err := g.writeStateLocked(*g.st); err != nil {
			slog.Error(LogIncomplete, "err", logsafe.Err(err))
		}
	}
	if err := g.db.MarkIncomplete(ctx, now, gen); err != nil {
		slog.Error(LogIncomplete, "err", logsafe.Err(err))
	}
}

// Incomplete is when the record of removals became incomplete, and the
// generation of the latest removal it lacks: zero when it is whole.
func (g *Guard) Incomplete() (time.Time, int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inc.IncSince == 0 {
		return time.Time{}, 0
	}
	return time.Unix(g.inc.IncSince, 0), g.inc.IncGen
}

// Settle writes a new generation once a start has made its response: to the
// database first, with the marker cleared (and, after a restore, the time of
// it), then to the directory. A crash between the two leaves the database
// ahead, which is never taken for a restore. When the directory holds no
// guard yet, its lineage is written there first, at the database's
// generation (0 for a database without a guard), so that a crash, or a
// directory that cannot be written, never leaves a database with a guard
// over an empty directory: that is the sign of a rebuilt host. If that
// first write fails, the database is left as it was.
func (g *Guard) Settle(ctx context.Context, restoredAt time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.fileLock()()
	old := g.row
	var next store.RestoreGuardRow
	if old != nil {
		next = *old
	}
	next.Marked = false
	if !restoredAt.IsZero() {
		next.RestoredAt = restoredAt
	}
	if !g.usable() {
		if old == nil || (!old.Marked && restoredAt.IsZero()) {
			return nil
		}
		return g.swap(ctx, old, next)
	}
	var st State
	switch {
	case g.st != nil:
		st = *g.st
	case old != nil && old.Lineage != "":
		st.Lineage = old.Lineage
	default:
		st.Lineage = newLineage()
	}
	if old != nil && old.Lineage == st.Lineage && old.Gen > st.Gen {
		st.Gen = old.Gen
	}
	if g.st == nil {
		if err := writeStateFile(g.dir, st); err != nil {
			// The database keeps its guard, but a marker is cleared and a
			// restore's time recorded, so that a directory that cannot be
			// written does not make every start answer the same restore.
			if old != nil && (old.Marked || !restoredAt.IsZero()) {
				keep := *old
				keep.Marked, keep.RestoredAt = false, next.RestoredAt
				_ = g.swap(ctx, old, keep)
			}
			return err
		}
		first := st
		g.st = &first
	}
	st.Gen++
	next.Lineage, next.Gen, next.At = st.Lineage, st.Gen, g.now()
	if err := g.swap(ctx, old, next); err != nil {
		return err
	}
	err := g.writeStateLocked(st)
	g.checkpointLocked()
	return err
}

func (g *Guard) swap(ctx context.Context, old *store.RestoreGuardRow, next store.RestoreGuardRow) error {
	ok, err := g.db.SwapRestoreGuard(ctx, old, next)
	if err != nil {
		return err
	}
	if !ok {
		return ErrChanged
	}
	g.row = &next
	return nil
}

// writeStateFile writes the directory's copy; tests replace it to make the
// write fail.
var writeStateFile = writeState

func (g *Guard) writeStateLocked(st State) error {
	st.IncSince, st.IncGen = g.inc.IncSince, g.inc.IncGen
	if err := writeStateFile(g.dir, st); err != nil {
		g.stale = true
		return err
	}
	g.st, g.stale = &st, false
	return nil
}

// Advance moves the generation on: in the database (only if its guard is as
// the guard last left it), then in the directory. While the directory lags
// the database, it first catches the directory up, so the two are never
// more than one write apart. ErrChanged means the database was replaced or
// marked meanwhile.
func (g *Guard) Advance(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.fileLock()()
	return g.advanceLocked(ctx)
}

func (g *Guard) advanceLocked(ctx context.Context) error {
	if !g.usable() || g.row == nil || g.row.Lineage == "" {
		return nil
	}
	if g.stale {
		return g.writeStateLocked(State{Lineage: g.row.Lineage, Gen: g.row.Gen})
	}
	next := *g.row
	next.Gen++
	next.At = g.now()
	if err := g.swap(ctx, g.row, next); err != nil {
		return err
	}
	return g.writeStateLocked(State{Lineage: next.Lineage, Gen: next.Gen})
}

// Tick is the running gateway's check, once a minute: it reads the
// database's guard, judges it, and moves the generation on when it is not a
// restore. A restore found here is a database replaced, or marked, under a
// running gateway.
func (g *Guard) Tick(ctx context.Context) (Verdict, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.fileLock()()
	row, err := g.readRow(ctx)
	if err != nil {
		return Verdict{}, err
	}
	// A directory that lags its last write is judged by what was last
	// written to the database, and caught up first; it is never taken for a
	// restore of its own database.
	st := g.st
	if g.stale && g.row != nil && g.row.Lineage != "" {
		st = &State{Lineage: g.row.Lineage, Gen: g.row.Gen}
		if err := g.writeStateLocked(*st); err != nil {
			slog.Error(LogWrite, "err", err)
		}
	}
	if v := judge(row, st, g.usable(), false); v.Restored {
		return v, nil
	}
	g.row = row
	err = g.advanceLocked(ctx)
	if g.now().Sub(g.checkpointed) >= checkpointEvery {
		g.checkpointLocked()
	}
	return Verdict{}, err
}

// Removal is an entry Revoke records.
type Removal struct {
	Kind string
	Args []string
}

// Revoke makes a removal under the guard's lock and the ledger's file lock,
// which every process on the guard directory takes. prepare reads what the
// removal will take away and names it; the database's generation is read
// again under both locks; each removal is appended to the ledger, synced, as
// an intent under that generation; then change makes it. If change fails, a
// void line for each intent follows, under the same locks. The generation
// then moves on. Tick, every other move of the generation and every other
// process's removal wait meanwhile.
//
// The removal is never held back by its record: a stolen card, passkey or
// authenticator must be withdrawable during an incident even when the
// ledger cannot be written. If an intent cannot be appended, or the
// directory cannot be used, the removal is made all the same, logged at
// ERROR as unrecorded, and the record is marked incomplete (in the
// generation file and the database), so that a restore of a database from
// before it reports the record as partial. A crash between an intent and its
// void makes again, after a restore, a removal that may not have happened,
// which errs towards revoking.
func (g *Guard) Revoke(ctx context.Context, prepare func() ([]Removal, error), change func() error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.fileLock()()
	rs, err := prepare()
	if err != nil {
		return err
	}
	if len(rs) == 0 {
		return change()
	}
	lineage, gen, ok := g.currentLocked(ctx)
	var written []Entry
	recorded := g.usable() && ok
	if recorded {
		for _, r := range rs {
			e := Entry{Lineage: lineage, Gen: gen, At: g.now().Unix(), Kind: r.Kind, Args: r.Args}
			seq, err := g.appendLocked(e)
			if err != nil {
				recorded = false
				break
			}
			e.Seq = seq
			written = append(written, e)
		}
	}
	// Without RESTORE_GUARD_DIR there is no record to keep, and nothing
	// to say about each removal; a directory set but unusable is another
	// matter.
	if !recorded && g.dir != "" {
		for _, r := range rs {
			slog.Error(LogUnrecorded, "kind", logsafe.Value(r.Kind))
		}
		g.markIncompleteLocked(ctx, gen)
	}
	if err := change(); err != nil {
		// A change that made only some of its removals says which
		// (PartialError); only the intents of the others are voided. With
		// no error inside, the change succeeded, and goes on as one.
		var partial *PartialError
		if errors.As(err, &partial) {
			var undone []Entry
			for i, w := range written {
				if i >= len(partial.Done) || !partial.Done[i] {
					undone = append(undone, w)
				}
			}
			written = undone
		}
		g.voidLocked(written)
		if partial == nil || partial.Err != nil {
			return err
		}
	}
	if err := g.advanceLocked(ctx); err != nil && !errors.Is(err, ErrChanged) {
		slog.Error(LogWrite, "err", logsafe.Err(err))
	}
	return nil
}

// PartialError is a change that made only some of its removals: Done[i]
// reports whether the ith removal prepare named was made (or was already
// gone), so that only the others' intents are voided. Err is its failure,
// or nil when it succeeded and simply had nothing to do for the others (the
// access review's removal of grants given again meanwhile).
type PartialError struct {
	Done []bool
	Err  error
}

func (e *PartialError) Error() string {
	if e.Err == nil {
		return "some removals were not needed"
	}
	return e.Err.Error()
}
func (e *PartialError) Unwrap() error { return e.Err }

// currentLocked is the lineage and generation a removal is recorded under:
// the database's guard as it is now, read under the locks, when it is of the
// guard's lineage and not behind it (another process may have moved it on,
// and the guard takes it up so that its own next move follows on);
// otherwise the guard's own.
func (g *Guard) currentLocked(ctx context.Context) (string, int64, bool) {
	if db, err := g.readRow(ctx); err == nil && db != nil && db.Lineage != "" && !db.Marked &&
		g.row != nil && db.Lineage == g.row.Lineage && db.Gen >= g.row.Gen {
		g.row = db
	}
	switch {
	case g.row != nil && g.row.Lineage != "":
		return g.row.Lineage, g.row.Gen, true
	case g.st != nil:
		return g.st.Lineage, g.st.Gen, true
	}
	return "", 0, false
}

// voidLocked appends a void line for each intent in written, naming it by
// its number, generation and kind, so that a line of another process that
// happened to share its number can never be cancelled by it.
func (g *Guard) voidLocked(written []Entry) {
	for _, w := range written {
		e := Entry{Lineage: w.Lineage, Gen: w.Gen, At: g.now().Unix(), Kind: KindVoid,
			Args: []string{strconv.FormatInt(w.Seq, 10), strconv.FormatInt(w.Gen, 10), w.Kind}}
		if _, err := g.appendLocked(e); err != nil {
			slog.Error(LogRecord, "kind", KindVoid, "err", logsafe.Err(err))
		}
	}
}

// Void makes every outstanding code, setup code and invitation unusable.
func (g *Guard) Void(ctx context.Context, now time.Time) (store.Voided, error) {
	return g.db.VoidOutstanding(ctx, now)
}
