package restoreguard

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func numbersOf(t *testing.T, dir string) []int64 {
	t.Helper()
	raw, _, err := readLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []int64
	for _, e := range raw {
		out = append(out, e.Seq)
	}
	return out
}

func unbroken(t *testing.T, seqs []int64) {
	t.Helper()
	seen := map[int64]bool{}
	for i, n := range seqs {
		if seen[n] {
			t.Fatalf("number %d given twice: %v", n, seqs)
		}
		seen[n] = true
		if i > 0 && n != seqs[i-1]+1 {
			t.Fatalf("the numbers break at %d: %v", i, seqs)
		}
	}
}

func member(addr string) func() ([]Removal, error) {
	return func() ([]Removal, error) { return one(KindMember, "ward", addr), nil }
}

// TestTwoProcessesNumberOneRun: two guards on one directory (the gateway
// and a command beside it), each with its own handle on the lock file,
// append in turn and at once, and the lineage's lines run on unbroken.
func TestTwoProcessesNumberOneRun(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	other := Open(e.dir, e.st, e.now)
	if err := other.LoadRow(ctx); err != nil {
		t.Fatal(err)
	}
	nothing := func() error { return nil }
	// In turn: each must see the other's line.
	for i := range 3 {
		g := []*Guard{e.g, other}[i%2]
		if err := g.Revoke(ctx, member("a@example.com"), nothing); err != nil {
			t.Fatal(err)
		}
	}
	unbroken(t, numbersOf(t, e.dir))
	// At once.
	var wg sync.WaitGroup
	for _, g := range []*Guard{e.g, other} {
		wg.Add(1)
		go func(g *Guard) {
			defer wg.Done()
			for range 20 {
				g.Revoke(ctx, member("b@example.com"), nothing)
			}
		}(g)
	}
	wg.Wait()
	unbroken(t, numbersOf(t, e.dir))
}

// TestAppendDuringAResealIsKept: a command's line appended while the
// gateway seals the ledger again is not lost by the re-seal's replacement
// of the file.
func TestAppendDuringAResealIsKept(t *testing.T) {
	ctx := context.Background()
	old := keyring(t, "a", "")
	e := newEnv(t)
	e.kr = old
	e.start()
	for range 30 {
		e.g.Revoke(ctx, member("a@example.com"), func() error { return nil })
	}
	rotating := keyring(t, "b", "a")
	cli := Open(e.dir, e.st, e.now)
	cli.SetKeyring(rotating.Seal, rotating.Open)
	cli.LoadRow(ctx)
	e.g.SetKeyring(rotating.Seal, rotating.Open)
	before := len(numbersOf(t, e.dir))
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		e.g.ResealLedger(openWhich(rotating))
	}()
	go func() {
		defer wg.Done()
		for range 10 {
			cli.Revoke(ctx, member("c@example.com"), func() error { return nil })
		}
	}()
	wg.Wait()
	got := numbersOf(t, e.dir)
	if len(got) < before+10 {
		t.Fatalf("%d lines after the re-seal and ten appends, want at least %d", len(got), before+10)
	}
	unbroken(t, got)
	entries, bad, _ := ReadLedger(e.dir, keyring(t, "b", "").Open)
	_ = entries
	if bad != 0 {
		t.Logf("%d lines still under the old key (a line appended after the re-seal read the file)", bad)
	}
}

// TestVoidCancelsOnlyItsOwnIntent: a void names its intent by number,
// generation and kind, so another process's line with the same number is
// never cancelled by it.
func TestVoidCancelsOnlyItsOwnIntent(t *testing.T) {
	entries := []Entry{
		{Lineage: "L", Seq: 5, Gen: 3, Kind: KindMember, Args: []string{"w", "a@example.com"}},
		{Lineage: "L", Seq: 5, Gen: 4, Kind: KindPasskey, Args: []string{"cred"}},
		{Lineage: "L", Seq: 6, Gen: 3, Kind: KindVoid, Args: []string{"5", "3", KindMember}},
	}
	got := selectEntries(entries, Verdict{Known: true, Lineage: "L", All: true})
	if len(got) != 1 || got[0].Kind != KindPasskey {
		t.Errorf("selected %+v, want the passkey alone", got)
	}
}

// TestUpToCountsOnlyBeforeTheGap: a partial record counts as recorded up to
// its reach only the removals before the gap.
func TestUpToCountsOnlyBeforeTheGap(t *testing.T) {
	at := int64(1_800_000_000)
	entries := []Entry{
		{Lineage: "L", Seq: 2, At: at, Kind: KindMember},
		{Lineage: "L", Seq: 3, At: at + 1, Kind: KindMember},
		{Lineage: "L", Seq: 6, At: at + 9, Kind: KindMember},
	}
	v := Verdict{ReachSeq: 3, ReachesTo: time.Unix(at+1, 0)}
	if n := UpTo(entries, v); n != 2 {
		t.Errorf("UpTo = %d, want 2", n)
	}
}

// passkeyAdder adds a passkey for amy just after her passkeys are first
// listed, as a phone registering at that moment would.
type passkeyAdder struct {
	store.Store
	once sync.Once
}

func (p *passkeyAdder) ListPasskeys(ctx context.Context, email string) ([]store.Passkey, error) {
	ps, err := p.Store.ListPasskeys(ctx, email)
	p.once.Do(func() {
		p.Store.CreatePasskey(ctx, store.Passkey{Email: "amy@example.com", CredentialID: []byte("added-meanwhile"), PublicKey: []byte{1}, UserHandle: []byte{2}, Alg: -7, CreatedAt: time.Now()})
	})
	return ps, err
}

// TestRemovingAllPasskeysSparesOneAddedMeanwhile: removing a person's
// passkeys removes those it recorded, and never one added in between,
// which would go unrecorded.
func TestRemovingAllPasskeysSparesOneAddedMeanwhile(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	seed(t, ctx, e.st)
	n, err := e.g.Wrap(&passkeyAdder{Store: e.st}).DeletePasskeys(ctx, "amy@example.com")
	if err != nil || n != 1 {
		t.Fatalf("removed %d: %v", n, err)
	}
	if _, ok, _ := e.st.PasskeyByCredentialID(ctx, []byte("added-meanwhile")); !ok {
		t.Error("a passkey added during the removal was removed unrecorded")
	}
	for _, x := range removalsIn(t, e.dir) {
		if x.Kind == KindPasskey && strings.Contains(strings.Join(x.Args, ","), credKey([]byte("added-meanwhile"))) {
			t.Error("a passkey that was not removed was recorded")
		}
	}
}

// TestOtherProcessWaitsForARemoval: while one process's removal is under
// way, another process's removal waits on the ledger's file lock, so it
// cannot take a number, or move the generation, in between.
func TestOtherProcessWaitsForARemoval(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	other := Open(e.dir, e.st, e.now)
	if err := other.LoadRow(ctx); err != nil {
		t.Fatal(err)
	}
	inside, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- e.g.Revoke(ctx, member("a@example.com"), func() error {
			close(inside)
			<-release
			return nil
		})
	}()
	<-inside
	lines := len(numbersOf(t, e.dir))
	second := make(chan error, 1)
	go func() { second <- other.Revoke(ctx, member("b@example.com"), func() error { return nil }) }()
	select {
	case <-second:
		t.Fatal("the other process's removal went ahead during the first")
	case <-time.After(150 * time.Millisecond):
	}
	if n := len(numbersOf(t, e.dir)); n != lines {
		t.Fatalf("the other process wrote %d lines during the first removal", n-lines)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	unbroken(t, numbersOf(t, e.dir))
}
