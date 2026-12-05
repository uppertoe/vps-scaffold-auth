package store

import (
	"context"
	"testing"
	"time"
)

func TestTOTPAttemptCounterWindowAndClear(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	t0 := time.Unix(1_700_000_000, 0)
	const window = 15 * time.Minute
	const email = "admin@example.com"

	// Attempts accumulate within the window.
	if n, err := s.ReserveTOTPAttempt(ctx, email, window, t0); err != nil || n != 1 {
		t.Fatalf("attempt 1 = %d err %v, want 1", n, err)
	}
	if n, _ := s.ReserveTOTPAttempt(ctx, email, window, t0.Add(time.Minute)); n != 2 {
		t.Errorf("attempt 2 = %d, want 2", n)
	}
	// An attempt past the window restarts the counter at 1.
	if n, _ := s.ReserveTOTPAttempt(ctx, email, window, t0.Add(20*time.Minute)); n != 1 {
		t.Errorf("attempt after window = %d, want 1 (restart)", n)
	}
	if n, _ := s.ReserveTOTPAttempt(ctx, email, window, t0.Add(21*time.Minute)); n != 2 {
		t.Errorf("attempt 2 of the new window = %d, want 2", n)
	}
	// Clearing (on success) resets the counter.
	if err := s.ClearTOTPFailures(ctx, email); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.ReserveTOTPAttempt(ctx, email, window, t0.Add(22*time.Minute)); n != 1 {
		t.Errorf("attempt after clear = %d, want 1", n)
	}
}
