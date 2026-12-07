package store

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// far is a ceiling no step in these tests reaches.
const far = int64(1) << 40

// UseTOTPStep accepts each step once, and never a step at or below the last
// one accepted, for an address with a secret; it accepts nothing for an
// address without one, or for a secret no longer stored.
func TestUseTOTPStep(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	use := func(sealed string, step int64) bool {
		t.Helper()
		ok, ahead, err := s.UseTOTPStep(ctx, "a@example.com", sealed, step, far)
		if err != nil || ahead {
			t.Fatalf("step %d: %v, ahead %v", step, err, ahead)
		}
		return ok
	}
	if use("sealed", 10) {
		t.Fatal("a step was accepted for an address with no secret")
	}
	if err := s.SetTOTPSecret(ctx, "a@example.com", "sealed"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		step int64
		want bool
	}{{10, true}, {10, false}, {9, false}, {11, true}, {11, false}, {13, true}, {12, false}} {
		if got := use("sealed", c.step); got != c.want {
			t.Errorf("step %d: %v, want %v", c.step, got, c.want)
		}
	}
	// A new secret through SetTOTPSecret (-totp-enroll, the lab seed) starts
	// again from no step, and a code checked against the old secret is
	// refused: the write names the secret it was checked against.
	if err := s.SetTOTPSecret(ctx, "a@example.com", "sealed2"); err != nil {
		t.Fatal(err)
	}
	if use("sealed", 20) {
		t.Error("a code checked against a replaced secret was accepted")
	}
	if !use("sealed2", 5) {
		t.Error("a new secret kept the old secret's last step")
	}
}

// A stored step beyond the ceiling, as a clock that ran ahead would leave,
// is overwritten by the next code and reported; one at the ceiling still
// refuses an earlier step.
func TestUseTOTPStepAheadOfTheClock(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.SetTOTPSecret(ctx, "a@example.com", "sealed"); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := s.UseTOTPStep(ctx, "a@example.com", "sealed", 100, far); !ok {
		t.Fatal("the first step was refused")
	}
	if ok, ahead, err := s.UseTOTPStep(ctx, "a@example.com", "sealed", 20, 100); err != nil || ok || ahead {
		t.Errorf("a stored step at the ceiling: ok %v, ahead %v, %v; want refused", ok, ahead, err)
	}
	if ok, ahead, err := s.UseTOTPStep(ctx, "a@example.com", "sealed", 20, 99); err != nil || !ok || !ahead {
		t.Errorf("a stored step beyond the ceiling: ok %v, ahead %v, %v; want accepted and reported", ok, ahead, err)
	}
	if ok, _, _ := s.UseTOTPStep(ctx, "a@example.com", "sealed", 20, 99); ok {
		t.Error("the step that replaced the one ahead was accepted twice")
	}
}

// Of many requests racing with one step, exactly one is accepted.
func TestUseTOTPStepRace(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.SetTOTPSecret(ctx, "a@example.com", "sealed"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, _, err := s.UseTOTPStep(ctx, "a@example.com", "sealed", 42, far)
			if err != nil {
				t.Error(err)
			}
			if ok {
				mu.Lock()
				won++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if won != 1 {
		t.Fatalf("%d requests accepted one step, want 1", won)
	}
}

// A confirmed pending secret is saved with the step of the code that
// confirmed it, so that code cannot be accepted again.
func TestConfirmTOTPPendingSavesTheStep(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	p := TOTPPending{SessionID: 1, Email: "a@example.com", Secret: "sealed", Source: TOTPSourceReplace, ExpiresAt: now.Add(time.Minute)}
	if err := s.SaveTOTPPending(ctx, p, now); err != nil {
		t.Fatal(err)
	}
	p.UsedStep = 50
	if err := s.ConfirmTOTPPending(ctx, p, nil, now); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := s.UseTOTPStep(ctx, "a@example.com", "sealed", 50, far); ok {
		t.Error("the confirming code's step was accepted again")
	}
	if ok, _, _ := s.UseTOTPStep(ctx, "a@example.com", "sealed", 51, far); !ok {
		t.Error("the next step was refused")
	}
}

// A path holding "#", "?" or "%" opens the file it names, read-write and
// read-only. Unescaped, SQLite would have opened the file named by the part
// before the "#" or "?".
func TestOpenSQLitePathWithURICharacters(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"seed#0.db", "a?b.db", "c%23d.db", "e%f.db"} {
		path := filepath.Join(dir, name)
		s, err := OpenSQLite(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := s.SetTOTPSecret(context.Background(), "a@example.com", "sealed"); err != nil {
			t.Fatal(err)
		}
		s.Close()
		if _, err := os.Stat(path); err != nil {
			t.Errorf("%s: the file named was not made: %v", name, err)
		}
		if err := CheckSchema(path); err != nil {
			t.Errorf("%s: the read-only open failed: %v", name, err)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		switch e.Name() {
		case "seed#0.db", "a?b.db", "c%23d.db", "e%f.db":
		default:
			if filepath.Ext(e.Name()) == ".db" || e.Name() == "seed" || e.Name() == "a" || e.Name() == "c#d.db" {
				t.Errorf("a file the path does not name was made: %s", e.Name())
			}
		}
	}
}
