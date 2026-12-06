package server

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

const (
	resealSessionSecret = "0123456789abcdef0123456789abcdef"
	resealPlainTOTP     = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	resealPlainPending  = "KRSXG5DSNFXGOIDBNZSCA5DPNNSW4ZLS"
	resealPlainCard     = "card-token-plain-0123456789"
)

var (
	resealKey = []byte("fedcba9876543210fedcba9876543210")
	otherKey  = []byte("ZYXWVUTSRQPONMLKJIHGFEDCBA987654")
)

// resealWorld is a database as a gateway that ran without DATA_ENCRYPTION_KEY
// left it, plus one secret sealed with the key and one sealed with a key
// the gateway does not hold.
func resealWorld(t *testing.T) *store.SQLite {
	t.Helper()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	derived, _ := secretbox.NewFromConfig([]byte(resealSessionSecret), nil)
	configured, _ := secretbox.New(resealKey)
	other, _ := secretbox.New(otherKey)
	seal := func(b *secretbox.Box, s string) string {
		v, err := b.Seal(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.SetTOTPSecret(ctx, "old@example.com", seal(derived, resealPlainTOTP)))
	must(st.SetTOTPSecret(ctx, "new@example.com", seal(configured, resealPlainTOTP)))
	must(st.SetTOTPSecret(ctx, "lost@example.com", seal(other, resealPlainTOTP)))
	must(st.SaveTOTPPending(ctx, store.TOTPPending{SessionID: 7, Email: "old@example.com", Secret: seal(derived, resealPlainPending), Source: "own", ExpiresAt: time.Now().Add(time.Hour)}, time.Now()))
	_, err = st.CreateBreakGlassCode(ctx, store.BreakGlassCode{Label: "Lab 1", App: "lab", Role: "user", TokenEnc: seal(derived, resealPlainCard), TokenHash: "h1"})
	must(err)
	return st
}

// storedSealed reads the three kinds of sealed value back.
func storedSealed(t *testing.T, st *store.SQLite) (totp map[string]string, pending, card string) {
	t.Helper()
	ctx := context.Background()
	totp = map[string]string{}
	for _, e := range []string{"old@example.com", "new@example.com", "lost@example.com"} {
		v, _, err := st.GetTOTPSecret(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		totp[e] = v
	}
	p, _, err := st.GetTOTPPending(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := st.LookupBreakGlassByTokenHash(ctx, "h1")
	if err != nil {
		t.Fatal(err)
	}
	return totp, p.Secret, c.TokenEnc
}

func captureLogf(lines *[]string) func(string, ...any) {
	return func(format string, args ...any) { *lines = append(*lines, fmt.Sprintf(format, args...)) }
}

// A database whose secrets were sealed with the key derived from
// SESSION_SECRET is sealed again with DATA_ENCRYPTION_KEY at start, and
// every secret then opens with that key alone, as the release before this
// one opens it (secretbox.NewFromConfig with the key set), so a rollback
// reads the re-sealed data. A secret already sealed with the key is left
// byte for byte; one that opens with neither key is left and counted. A
// second start changes nothing. The log carries counts, never a key, the
// session secret or a secret's value.
func TestResealDerivedSecrets(t *testing.T) {
	st := resealWorld(t)
	beforeTOTP, _, _ := storedSealed(t, st)
	var lines []string
	if err := resealDerived(context.Background(), st, []byte(resealSessionSecret), resealKey, captureLogf(&lines)); err != nil {
		t.Fatal(err)
	}
	totp, pending, card := storedSealed(t, st)
	previous, _ := secretbox.NewFromConfig([]byte(resealSessionSecret), resealKey)
	for name, v := range map[string]string{"old totp": totp["old@example.com"], "new totp": totp["new@example.com"], "pending": pending, "card": card} {
		want := map[string]string{"old totp": resealPlainTOTP, "new totp": resealPlainTOTP, "pending": resealPlainPending, "card": resealPlainCard}[name]
		if got, err := previous.Open(v); err != nil || got != want {
			t.Errorf("%s does not open with DATA_ENCRYPTION_KEY: %v", name, err)
		}
	}
	if totp["new@example.com"] != beforeTOTP["new@example.com"] {
		t.Error("a secret already sealed with DATA_ENCRYPTION_KEY was rewritten")
	}
	if totp["lost@example.com"] != beforeTOTP["lost@example.com"] {
		t.Error("a secret that opens with neither key was rewritten")
	}
	log := strings.Join(lines, "\n")
	if !strings.Contains(log, "3 stored secrets were sealed with the key derived from SESSION_SECRET") ||
		!strings.Contains(log, "ERROR secrets: 1 values in totp_secrets.secret open with neither") {
		t.Errorf("start log = %q", log)
	}
	derivedKey := string(secretbox.DeriveKey([]byte(resealSessionSecret)))
	for _, secret := range []string{resealSessionSecret, string(resealKey), derivedKey, hex.EncodeToString(resealKey), hex.EncodeToString([]byte(derivedKey)), resealPlainTOTP, resealPlainPending, resealPlainCard} {
		if strings.Contains(log, secret) {
			t.Errorf("the log carries key material or a secret: %q", log)
		}
	}

	// A second start finds nothing to seal again and writes nothing.
	lines = nil
	if err := resealDerived(context.Background(), st, []byte(resealSessionSecret), resealKey, captureLogf(&lines)); err != nil {
		t.Fatal(err)
	}
	again, againPending, againCard := storedSealed(t, st)
	for e := range totp {
		if again[e] != totp[e] {
			t.Errorf("the second start rewrote %s's secret", e)
		}
	}
	if againPending != pending || againCard != card {
		t.Error("the second start rewrote a secret")
	}
	if strings.Contains(strings.Join(lines, "\n"), "sealed again") {
		t.Errorf("the second start says it sealed secrets again: %q", lines)
	}
}

// With no DATA_ENCRYPTION_KEY nothing is touched: the derived key is the
// at-rest key.
func TestResealDerivedWithoutAKeyDoesNothing(t *testing.T) {
	st := resealWorld(t)
	beforeTOTP, beforePending, beforeCard := storedSealed(t, st)
	var lines []string
	if err := resealDerived(context.Background(), st, []byte(resealSessionSecret), nil, captureLogf(&lines)); err != nil || len(lines) != 0 {
		t.Fatalf("resealDerived without a key = %v, %q", err, lines)
	}
	totp, pending, card := storedSealed(t, st)
	if totp["old@example.com"] != beforeTOTP["old@example.com"] || pending != beforePending || card != beforeCard {
		t.Error("a secret was rewritten without DATA_ENCRYPTION_KEY")
	}
}

// With the wrong DATA_ENCRYPTION_KEY, a secret sealed with the right one
// opens with neither key: it is left as it is, counted, and refused where it
// is used, never sealed over.
func TestResealDerivedWithTheWrongKeyFailsClosed(t *testing.T) {
	st := resealWorld(t)
	beforeTOTP, _, _ := storedSealed(t, st)
	var lines []string
	if err := resealDerived(context.Background(), st, []byte(resealSessionSecret), otherKey, captureLogf(&lines)); err != nil {
		t.Fatal(err)
	}
	totp, _, _ := storedSealed(t, st)
	if totp["new@example.com"] != beforeTOTP["new@example.com"] {
		t.Error("a secret sealed with another key was rewritten")
	}
	wrong, _ := secretbox.New(otherKey)
	if _, err := wrong.Open(totp["new@example.com"]); err == nil {
		t.Error("a secret sealed with another key opens with the wrong one")
	}
	if !strings.Contains(strings.Join(lines, "\n"), "ERROR secrets: 1 values in totp_secrets.secret open with neither") {
		t.Errorf("start log = %q", lines)
	}
}

// resealFails is a store whose re-seal cannot be written.
type resealFails struct{ store.Store }

func (resealFails) ResealSecrets(context.Context, time.Time, func(string, string) (string, bool, error)) (bool, error) {
	return false, errors.New("disk full")
}

// When the re-seal cannot be written the gateway does not start, and
// nothing is changed: the transaction is all or nothing.
func TestResealFailureRefusesStart(t *testing.T) {
	srv, _ := testServer(t)
	cfg := *srv.cfg
	cfg.DataEncryptionKey = resealKey
	if _, err := New(&cfg, resealFails{srv.store}, &captureSender{}); err == nil || !strings.Contains(err.Error(), "stored secrets") {
		t.Fatalf("New with a failing re-seal = %v, want a refusal", err)
	}
	st := resealWorld(t)
	before, beforePending, beforeCard := storedSealed(t, st)
	_, err := st.ResealSecrets(context.Background(), time.Now(), func(column, value string) (string, bool, error) {
		if column == "break_glass_codes.token_enc" {
			return "", false, errors.New("stop")
		}
		return "v1:changed", true, nil
	})
	if err == nil {
		t.Fatal("a failing re-seal reported success")
	}
	after, afterPending, afterCard := storedSealed(t, st)
	for e := range before {
		if after[e] != before[e] {
			t.Errorf("a failed re-seal changed %s's secret", e)
		}
	}
	if afterPending != beforePending || afterCard != beforeCard {
		t.Error("a failed re-seal changed a secret")
	}
}

// The re-seal runs once. After it has completed, a value sealed with the
// derived key and written into the database later (by someone with write
// access who also knows SESSION_SECRET) is left as it is at every later
// start, and never opens with DATA_ENCRYPTION_KEY. A re-seal that failed
// records nothing, so the next start tries again.
func TestResealRunsOnce(t *testing.T) {
	st := resealWorld(t)
	failed := errors.New("stop")
	if _, err := st.ResealSecrets(context.Background(), time.Now(), func(string, string) (string, bool, error) { return "", false, failed }); !errors.Is(err, failed) {
		t.Fatalf("a failing re-seal = %v", err)
	}
	var lines []string
	if err := resealDerived(context.Background(), st, []byte(resealSessionSecret), resealKey, captureLogf(&lines)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "3 stored secrets were sealed") {
		t.Fatalf("the re-seal after a failed one did not run: %q", lines)
	}
	derived, _ := secretbox.NewFromConfig([]byte(resealSessionSecret), nil)
	planted, err := derived.Seal(resealPlainTOTP)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTOTPSecret(context.Background(), "planted@example.com", planted); err != nil {
		t.Fatal(err)
	}
	lines = nil
	if err := resealDerived(context.Background(), st, []byte(resealSessionSecret), resealKey, captureLogf(&lines)); err != nil || len(lines) != 0 {
		t.Fatalf("a later start = %v, %q; want nothing done", err, lines)
	}
	got, _, _ := st.GetTOTPSecret(context.Background(), "planted@example.com")
	configured, _ := secretbox.New(resealKey)
	if _, err := configured.Open(got); got != planted || err == nil {
		t.Error("a value planted after the re-seal was sealed again with DATA_ENCRYPTION_KEY")
	}
}
