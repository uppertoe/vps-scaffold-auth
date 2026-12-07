package restoreguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// failSecondDelete fails the second passkey deletion it is asked for.
type failSecondDelete struct {
	store.Store
	calls int
}

func (f *failSecondDelete) DeletePasskey(ctx context.Context, email string, id int64) (bool, error) {
	f.calls++
	if f.calls == 2 {
		return false, errors.New("the disk refused the deletion")
	}
	return f.Store.DeletePasskey(ctx, email, id)
}

// TestPartialPasskeyRemovalVoidsOnlyTheRest: removing three passkeys, of
// which the second deletion fails, voids the intents of the second and
// third and keeps the first's, which was made.
func TestPartialPasskeyRemovalVoidsOnlyTheRest(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	for _, c := range []string{"one", "two", "three"} {
		if _, err := e.st.CreatePasskey(ctx, store.Passkey{Email: "amy@example.com", CredentialID: []byte(c), PublicKey: []byte{1}, UserHandle: []byte{2}, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.g.Wrap(&failSecondDelete{Store: e.st}).DeletePasskeys(ctx, "amy@example.com"); err == nil {
		t.Fatal("the failure was lost")
	}
	all := removalsIn(t, e.dir)
	got := selectEntries(all, Verdict{Known: true, Lineage: all[0].Lineage, All: true})
	if len(got) != 1 {
		t.Fatalf("selected %+v, want the one removal made", got)
	}
	// The one kept is the one removed; the other two are still there.
	left := 0
	for _, c := range []string{"one", "two", "three"} {
		_, ok, _ := e.st.PasskeyByCredentialID(ctx, []byte(c))
		if ok {
			left++
		} else if credKey([]byte(c)) != got[0].Args[0] {
			t.Errorf("the removal kept is not of the passkey removed (%s)", c)
		}
	}
	if left != 2 {
		t.Errorf("%d passkeys left, want 2", left)
	}
}

// TestNoGuardDirectoryMarksNothing: without RESTORE_GUARD_DIR, as on a
// server not yet set up for it, a removal marks no incomplete record.
func TestNoGuardDirectoryMarksNothing(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.dir = ""
	e.start()
	if err := e.g.Revoke(ctx, member("a@example.com"), func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if since, _ := e.g.Incomplete(); !since.IsZero() {
		t.Error("a removal without RESTORE_GUARD_DIR marked the record incomplete")
	}
	if row, ok, _ := e.st.RestoreGuard(ctx); ok && !row.IncompleteSince.IsZero() {
		t.Error("the database was marked")
	}
}

// TestHeldFileLockIsBounded: a command stalled while holding the ledger's
// lock holds a removal up for no longer than the bound; the removal is then
// made without the lock.
func TestHeldFileLockIsBounded(t *testing.T) {
	ctx := context.Background()
	was := fileLockWait
	fileLockWait = 200 * time.Millisecond
	t.Cleanup(func() { fileLockWait = was })
	e := newEnv(t)
	e.start()
	f, err := os.OpenFile(filepath.Join(e.dir, ledgerDir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.g.Revoke(ctx, member("a@example.com"), func() error { return nil }) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a held lock held the removal up past its bound")
	}
}
