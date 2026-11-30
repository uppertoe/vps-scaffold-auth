package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A pending secret is saved once, only for its own session and address, and
// only before it expires; a setup code is spent with it, and the
// first-administrator code only while no administrator has a secret.
func TestConfirmTOTPPending(t *testing.T) {
	s := newTestStore(t)
	ctx, now := context.Background(), time.Now()
	pending := func(sid int64, email, source, hash string, ttl time.Duration) TOTPPending {
		t.Helper()
		p := TOTPPending{SessionID: sid, Email: email, Secret: "v1:sealed-" + email, Source: source, CodeHash: hash, ExpiresAt: now.Add(ttl)}
		if err := s.SaveTOTPPending(ctx, p, now); err != nil {
			t.Fatal(err)
		}
		return p
	}

	p := pending(1, "a@example.com", TOTPSourceReplace, "", time.Minute)
	if err := s.ConfirmTOTPPending(ctx, p, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmTOTPPending(ctx, p, nil, now); !errors.Is(err, ErrTOTPPendingGone) {
		t.Fatalf("second confirm = %v", err)
	}
	q := pending(2, "b@example.com", TOTPSourceReplace, "", time.Minute)
	other := q
	other.Email = "c@example.com"
	if err := s.ConfirmTOTPPending(ctx, other, nil, now); !errors.Is(err, ErrTOTPPendingGone) {
		t.Fatalf("another address = %v", err)
	}
	if err := s.ConfirmTOTPPending(ctx, q, nil, now.Add(2*time.Minute)); !errors.Is(err, ErrTOTPPendingGone) {
		t.Fatalf("expired = %v", err)
	}

	// A setup code: spent once, and only while unexpired and unreplaced.
	if err := s.SaveTOTPSetupCode(ctx, TOTPSetupCode{Email: "d@example.com", CodeHash: "h1", CreatedBy: "a@example.com", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveTOTPSetupCode(ctx, TOTPSetupCode{Email: "d@example.com", CodeHash: "h2", CreatedBy: "a@example.com", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	old := pending(3, "d@example.com", TOTPSourceCode, "h1", time.Minute)
	if err := s.ConfirmTOTPPending(ctx, old, nil, now); !errors.Is(err, ErrTOTPSetupCodeGone) {
		t.Fatalf("replaced code = %v", err)
	}
	cur := pending(4, "d@example.com", TOTPSourceCode, "h2", time.Minute)
	if err := s.ConfirmTOTPPending(ctx, cur, nil, now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.GetTOTPSetupCode(ctx, "d@example.com"); ok {
		t.Fatal("the code survived its use")
	}

	// The first-administrator code.
	admins := []string{"a@example.com", "e@example.com"}
	f := pending(5, "e@example.com", TOTPSourceFirst, "fh", time.Minute)
	if err := s.ConfirmTOTPPending(ctx, f, admins, now); !errors.Is(err, ErrTOTPSecretExists) {
		t.Fatalf("first code with a secret set up = %v", err)
	}
	if spent, _ := s.TOTPSetupSpent(ctx, "fh"); spent {
		t.Fatal("a refused first code was recorded as spent")
	}
	if err := s.DeleteTOTPSecret(ctx, "a@example.com"); err != nil {
		t.Fatal(err)
	}
	f = pending(5, "e@example.com", TOTPSourceFirst, "fh", time.Minute)
	if err := s.ConfirmTOTPPending(ctx, f, admins, now); err != nil {
		t.Fatal(err)
	}
	if spent, _ := s.TOTPSetupSpent(ctx, "fh"); !spent {
		t.Fatal("the first code was not spent")
	}
	if err := s.DeleteTOTPSecret(ctx, "e@example.com"); err != nil {
		t.Fatal(err)
	}
	g := pending(6, "a@example.com", TOTPSourceFirst, "fh", time.Minute)
	if err := s.ConfirmTOTPPending(ctx, g, admins, now); !errors.Is(err, ErrTOTPSetupCodeGone) {
		t.Fatalf("spent first code = %v", err)
	}
	if any, _ := s.AnyTOTPSecret(ctx, admins); any {
		t.Fatal("a refused confirm saved a secret")
	}
}

// A database at schema version 1 made before the setup tables gains them,
// keeps its version, and still passes the baseline check.
func TestSetupTablesAreAddedWithoutANewVersion(t *testing.T) {
	path := openAltered(t, `DROP TABLE totp_setup_codes`, `DROP TABLE totp_pending`, `DROP TABLE totp_setup_spent`)
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v := userVersion(t, s); v != SchemaVersion {
		t.Fatalf("user_version = %d", v)
	}
	if _, _, err := s.GetTOTPSetupCode(context.Background(), "a@example.com"); err != nil {
		t.Fatal(err)
	}
}
