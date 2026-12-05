package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *SQLite {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestConsumeCodeHappyPath(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)

	if err := s.SaveCode(ctx, "a@example.com", "hash1", now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	res, _, err := s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "hash1", 5, 50, "", 0, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if res != ConsumeOK {
		t.Fatalf("res = %v, want ConsumeOK", res)
	}
	// Single use: a second consume finds nothing.
	res, _, _ = s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "hash1", 5, 50, "", 0, 0, now)
	if res != ConsumeNoCode {
		t.Errorf("replay res = %v, want ConsumeNoCode", res)
	}
}

func TestHasRecentCode(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	const ttl = 10 * time.Minute
	const cooldown = time.Minute
	// Callers pass minExpiry = now + TTL - cooldown: a code counts as "recent" iff
	// its expiry is later than this, i.e. it was issued within the last `cooldown`.
	minExpiry := now.Add(ttl - cooldown)

	// No row at all → not recent.
	if got, err := s.HasRecentCode(ctx, "a@example.com", minExpiry); err != nil || got {
		t.Fatalf("no row: got %v err %v, want false", got, err)
	}

	// Freshly issued (expires now+TTL) → recent.
	_ = s.SaveCode(ctx, "a@example.com", "hash1", now.Add(ttl))
	if got, err := s.HasRecentCode(ctx, "a@example.com", minExpiry); err != nil || !got {
		t.Fatalf("fresh row: got %v err %v, want true", got, err)
	}

	// Issued just over a cooldown ago (expires now+TTL-cooldown-1s, i.e. not later
	// than minExpiry) → stale, so a resend should be allowed.
	_ = s.SaveCode(ctx, "a@example.com", "hash1", now.Add(ttl-cooldown-time.Second))
	if got, err := s.HasRecentCode(ctx, "a@example.com", minExpiry); err != nil || got {
		t.Fatalf("stale row: got %v err %v, want false", got, err)
	}
}

func TestConsumeCodeExpired(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	_ = s.SaveCode(ctx, "a@example.com", "hash1", now.Add(time.Minute))
	res, _, _ := s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "hash1", 5, 50, "", 0, 0, now.Add(2*time.Minute))
	if res != ConsumeExpired {
		t.Errorf("res = %v, want ConsumeExpired", res)
	}
	// Expired code is cleared.
	res, _, _ = s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "hash1", 5, 50, "", 0, 0, now)
	if res != ConsumeNoCode {
		t.Errorf("res = %v, want ConsumeNoCode after expiry cleanup", res)
	}
}

func TestConsumeCodeAttemptCapPerIP(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	_ = s.SaveCode(ctx, "a@example.com", "right", now.Add(10*time.Minute))

	// maxAttempts=3 for the attacker IP: two mismatches, third hits the cap.
	const attacker = "9.9.9.9"
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", attacker, "wrong", 3, 50, "", 0, 0, now); res != ConsumeMismatch {
		t.Fatalf("attempt1 = %v, want ConsumeMismatch", res)
	}
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", attacker, "wrong", 3, 50, "", 0, 0, now); res != ConsumeMismatch {
		t.Fatalf("attempt2 = %v, want ConsumeMismatch", res)
	}
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", attacker, "wrong", 3, 50, "", 0, 0, now); res != ConsumeTooManyAttempts {
		t.Fatalf("attempt3 = %v, want ConsumeTooManyAttempts", res)
	}
	// The attacker's IP is now blocked — even a correct guess from it is refused.
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", attacker, "right", 3, 50, "", 0, 0, now); res != ConsumeTooManyAttempts {
		t.Errorf("attacker after cap = %v, want ConsumeTooManyAttempts", res)
	}
	// Burn resistance: the legitimate user (a different, non-spoofable IP) still
	// has a working code — the attacker's wrong guesses did NOT delete it.
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "right", 3, 50, "", 0, 0, now); res != ConsumeOK {
		t.Errorf("victim = %v, want ConsumeOK (code must survive an attacker's burn)", res)
	}
}

func TestConsumeCodeNoCode(t *testing.T) {
	s := newTestStore(t)
	res, _, err := s.ConsumeCode(context.Background(), "nobody@example.com", "1.1.1.1", "x", 5, 50, "", 0, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res != ConsumeNoCode {
		t.Errorf("res = %v, want ConsumeNoCode", res)
	}
}

func TestSaveCodeResetsAttempts(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	_ = s.SaveCode(ctx, "a@example.com", "old", now.Add(10*time.Minute))
	_, _, _ = s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "wrong", 5, 50, "", 0, 0, now) // attempts=1
	// Re-issue resets attempts and replaces the hash.
	_ = s.SaveCode(ctx, "a@example.com", "new", now.Add(10*time.Minute))
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "new", 5, 50, "", 0, 0, now); res != ConsumeOK {
		t.Errorf("res = %v, want ConsumeOK after re-issue", res)
	}
}

func TestTOTPSecretRoundTrip(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, ok, _ := s.GetTOTPSecret(ctx, "admin@example.com"); ok {
		t.Fatal("expected no secret initially")
	}
	if err := s.SetTOTPSecret(ctx, "admin@example.com", "SECRET123"); err != nil {
		t.Fatal(err)
	}
	secret, ok, err := s.GetTOTPSecret(ctx, "admin@example.com")
	if err != nil || !ok || secret != "SECRET123" {
		t.Errorf("GetTOTPSecret = %q ok=%v err=%v", secret, ok, err)
	}
	// Upsert replaces.
	_ = s.SetTOTPSecret(ctx, "admin@example.com", "SECRET456")
	secret, _, _ = s.GetTOTPSecret(ctx, "admin@example.com")
	if secret != "SECRET456" {
		t.Errorf("secret = %q, want replaced", secret)
	}

	// Delete removes it; deleting again is a no-op.
	if err := s.DeleteTOTPSecret(ctx, "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.GetTOTPSecret(ctx, "admin@example.com"); ok {
		t.Error("secret still present after delete")
	}
	if err := s.DeleteTOTPSecret(ctx, "admin@example.com"); err != nil {
		t.Errorf("delete of absent secret should be a no-op, got %v", err)
	}
}

// The per-IP cap alone lets a guesser who rotates source addresses keep going
// against one code. The aggregate cap bounds the code as a whole and burns it
// when spent, so the owner must request a fresh one and the guesser starts over.
func TestConsumeCodeAggregateCapAcrossIPs(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	_ = s.SaveCode(ctx, "a@example.com", "right", now.Add(10*time.Minute))

	// Per-IP cap 3, total cap 5: five different addresses, one wrong guess each.
	for i := 1; i <= 4; i++ {
		ip := fmt.Sprintf("10.0.0.%d", i)
		if res, _, _ := s.ConsumeCode(ctx, "a@example.com", ip, "wrong", 3, 5, "", 0, 0, now); res != ConsumeMismatch {
			t.Fatalf("guess %d from %s = %v, want ConsumeMismatch", i, ip, res)
		}
	}
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", "10.0.0.5", "wrong", 3, 5, "", 0, 0, now); res != ConsumeBurned {
		t.Fatalf("fifth wrong guess = %v, want ConsumeBurned", res)
	}
	// The code is gone: even the right value from a fresh address finds nothing.
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", "10.0.0.6", "right", 3, 5, "", 0, 0, now); res != ConsumeNoCode {
		t.Errorf("after the total is spent = %v, want ConsumeNoCode (code burned)", res)
	}
	// A fresh code starts with a clean total.
	_ = s.SaveCode(ctx, "a@example.com", "right2", now.Add(10*time.Minute))
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", "10.0.0.7", "right2", 3, 5, "", 0, 0, now); res != ConsumeOK {
		t.Errorf("fresh code = %v, want ConsumeOK", res)
	}
}

// A code's attempt budget is stored with the code, so a gateway restart
// neither refunds one network's spent guesses nor resets the code's total.
func TestCodeAttemptBudgetSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	path := filepath.Join(t.TempDir(), "auth.db")
	open := func() *SQLite {
		s, err := OpenSQLite(path)
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		return s
	}

	s := open()
	if err := s.SaveCode(ctx, "a@example.com", "right", now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// One network spends its budget of 5; three others spend 2 each, so the
	// code has taken 11 of its total of 12.
	for i := 0; i < 5; i++ {
		s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "wrong", 5, 12, "", 0, 0, now)
	}
	for _, ip := range []string{"2.2.2.2", "3.3.3.3", "4.4.4.4"} {
		for i := 0; i < 2; i++ {
			s.ConsumeCode(ctx, "a@example.com", ip, "wrong", 5, 12, "", 0, 0, now)
		}
	}
	s.Close()

	s = open()
	if res, _, err := s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "right", 5, 12, "", 0, 0, now); err != nil || res != ConsumeTooManyAttempts {
		t.Fatalf("spent network after restart = %v, %v; want ConsumeTooManyAttempts", res, err)
	}
	// The 12th wrong guess spends the total and burns the code.
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", "5.5.5.5", "wrong", 5, 12, "", 0, 0, now); res != ConsumeBurned {
		t.Fatalf("12th guess = %v, want ConsumeBurned", res)
	}
	s.Close()

	s = open()
	defer s.Close()
	if res, _, err := s.ConsumeCode(ctx, "a@example.com", "6.6.6.6", "right", 5, 12, "", 0, 0, now); err != nil || res != ConsumeNoCode {
		t.Fatalf("right code after the total was spent and the gateway restarted = %v, %v; want ConsumeNoCode (burned)", res, err)
	}
}

// The daily cap counts every wrong code for an address, across new codes and
// every network, survives a restart, and once reached refuses even the right
// code without comparing it. A refusal for a spent network's budget, which
// compares nothing, is not counted. The next day starts afresh.
func TestDailyWrongCodeCapAcrossCodesNetworksAndRestarts(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	path := filepath.Join(t.TempDir(), "auth.db")
	open := func() *SQLite {
		s, err := OpenSQLite(path)
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		return s
	}
	const day, cap = "2026-12-05", 6
	s := open()
	guess := func(ip, hash string) (ConsumeResult, int) {
		t.Helper()
		res, n, err := s.ConsumeCode(ctx, "a@example.com", ip, hash, 2, 50, day, cap, 0, now)
		if err != nil {
			t.Fatal(err)
		}
		return res, n.Address
	}
	// Three codes, each guessed at twice from a new network: six wrong.
	for i := 1; i <= 3; i++ {
		if err := s.SaveCode(ctx, "a@example.com", fmt.Sprintf("right%d", i), now.Add(10*time.Minute)); err != nil {
			t.Fatal(err)
		}
		ip := fmt.Sprintf("10.0.0.%d", i)
		guess(ip, "wrong")
		if i == 3 {
			s.Close()
			s = open()
		}
		guess(ip, "wrong")
		// The network's budget is spent: refused without a comparison, and
		// not counted.
		if i < 3 {
			if res, n := guess(ip, "wrong"); res != ConsumeTooManyAttempts || n != 2*i {
				t.Fatalf("spent network on code %d = %v with %d counted, want ConsumeTooManyAttempts with %d", i, res, n, 2*i)
			}
		}
	}
	if n, err := s.WrongCodesToday(ctx, "a@example.com", day); err != nil || n != cap {
		t.Fatalf("WrongCodesToday = %d, %v; want %d", n, err, cap)
	}
	if res, _ := guess("10.0.0.9", "right3"); res != ConsumeDailyCap {
		t.Fatalf("the right code at the cap = %v, want ConsumeDailyCap", res)
	}
	// The code was not compared or deleted, so on the next day the right
	// code is accepted.
	res, n, err := s.ConsumeCode(ctx, "a@example.com", "10.0.0.9", "right3", 2, 50, "2026-12-06", cap, 0, now)
	if err != nil || res != ConsumeOK || n.Address != 0 {
		t.Fatalf("the next day = %v, %d, %v; want ConsumeOK with nothing counted", res, n, err)
	}
	// Moving to a new day forgets the earlier days' counts.
	if n, _ := s.WrongCodesToday(ctx, "a@example.com", day); n != cap {
		t.Fatalf("a correct code changed the count: %d", n)
	}
	_ = s.SaveCode(ctx, "a@example.com", "right4", now.Add(10*time.Minute))
	if res, n, _ := s.ConsumeCode(ctx, "a@example.com", "10.0.0.9", "x", 2, 50, "2026-12-06", cap, 0, now); res != ConsumeMismatch || n.Address != 1 {
		t.Fatalf("a wrong code the next day = %v with %d counted, want ConsumeMismatch with 1", res, n)
	}
	if n, _ := s.WrongCodesToday(ctx, "a@example.com", day); n != 0 {
		t.Errorf("an earlier day's count was kept: %d", n)
	}
	s.Close()
}

// The cap is the same for an address with no code at all, so it says
// nothing about whether a code was sent.
func TestDailyWrongCodeCapWithNoCode(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	_ = s.SaveCode(ctx, "a@example.com", "right", now.Add(10*time.Minute))
	s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "wrong", 5, 50, "d", 1, 0, now)
	if _, err := s.db.ExecContext(ctx, `DELETE FROM codes`); err != nil {
		t.Fatal(err)
	}
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "x", 5, 50, "d", 1, 0, now); res != ConsumeDailyCap {
		t.Errorf("no code, at the cap = %v, want ConsumeDailyCap", res)
	}
}

// Every wrong code also counts for the site. Once the site's budget is
// reached, a request the caller does not exempt is refused without a
// comparison, and an exempt one (siteDailyWrong of zero) is compared and
// still counted; an address at its own cap is told so first. The count
// survives a restart.
func TestSiteWrongCodeBudget(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	path := filepath.Join(t.TempDir(), "auth.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	const day, site = "2026-12-05", 3
	for i, addr := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		_ = s.SaveCode(ctx, addr, "right", now.Add(10*time.Minute))
		res, n, err := s.ConsumeCode(ctx, addr, "1.1.1.1", "wrong", 5, 50, day, 20, site, now)
		if err != nil || res != ConsumeMismatch || n.Site != i+1 || n.Address != 1 {
			t.Fatalf("wrong code %d = %v, %+v, %v", i+1, res, n, err)
		}
	}
	s.Close()
	if s, err = OpenSQLite(path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.SaveCode(ctx, "d@example.com", "right", now.Add(10*time.Minute))
	if res, _, _ := s.ConsumeCode(ctx, "d@example.com", "1.1.1.1", "right", 5, 50, day, 20, site, now); res != ConsumeSitePaused {
		t.Fatalf("the right code over the site budget = %v, want ConsumeSitePaused", res)
	}
	if res, n, _ := s.ConsumeCode(ctx, "d@example.com", "1.1.1.1", "wrong", 5, 50, day, 20, 0, now); res != ConsumeMismatch || n.Site != 4 {
		t.Fatalf("an exempt wrong code = %v, %+v; want compared and counted", res, n)
	}
	if res, _, _ := s.ConsumeCode(ctx, "d@example.com", "1.1.1.1", "right", 5, 50, day, 20, 0, now); res != ConsumeOK {
		t.Fatalf("an exempt right code = %v, want ConsumeOK", res)
	}
	if res, _, _ := s.ConsumeCode(ctx, "a@example.com", "1.1.1.1", "x", 5, 50, day, 1, site, now); res != ConsumeDailyCap {
		t.Errorf("an address at its cap, the site paused = %v, want ConsumeDailyCap", res)
	}
	if n, _ := s.WrongCodesToday(ctx, SiteWrongCodes, day); n != 4 {
		t.Errorf("site count = %d, want 4", n)
	}
}
