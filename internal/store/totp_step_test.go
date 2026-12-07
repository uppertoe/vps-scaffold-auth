package store

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// UseTOTPStep accepts each step once, and never a step at or below the last
// one accepted, for an address with a secret; it accepts nothing for an
// address without one.
func TestUseTOTPStep(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if ok, err := s.UseTOTPStep(ctx, "a@example.com", 10); err != nil || ok {
		t.Fatalf("no secret: %v, %v", ok, err)
	}
	if err := s.SetTOTPSecret(ctx, "a@example.com", "sealed"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		step int64
		want bool
	}{{10, true}, {10, false}, {9, false}, {11, true}, {11, false}, {13, true}, {12, false}} {
		if ok, err := s.UseTOTPStep(ctx, "a@example.com", c.step); err != nil || ok != c.want {
			t.Errorf("step %d: %v, %v; want %v", c.step, ok, err, c.want)
		}
	}
	// A new secret through SetTOTPSecret keeps the last step.
	if err := s.SetTOTPSecret(ctx, "a@example.com", "sealed2"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.UseTOTPStep(ctx, "a@example.com", 13); ok {
		t.Error("replacing the secret forgot the last step")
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
			ok, err := s.UseTOTPStep(ctx, "a@example.com", 42)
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
	if ok, _ := s.UseTOTPStep(ctx, "a@example.com", 50); ok {
		t.Error("the confirming code's step was accepted again")
	}
	if ok, _ := s.UseTOTPStep(ctx, "a@example.com", 51); !ok {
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
