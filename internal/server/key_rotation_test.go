package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

var (
	rotationOldKey   = []byte("old-key-old-key-old-key-old-key-")
	rotationNewKey   = []byte("new-key-new-key-new-key-new-key-")
	rotationThirdKey = []byte("third-key-third-key-third-key-th")
)

// rotationWorld is a database whose secrets, one or more in each sealed
// column, were sealed with key.
func rotationWorld(t *testing.T, key []byte) *store.SQLite {
	t.Helper()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	b, _ := secretbox.New(key)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.SetTOTPSecret(ctx, "a@example.com", sealWith(t, b, resealPlainTOTP)))
	must(st.SetTOTPSecret(ctx, "b@example.com", sealWith(t, b, resealPlainTOTP+"B")))
	must(st.SaveTOTPPending(ctx, store.TOTPPending{SessionID: 7, Email: "a@example.com", Secret: sealWith(t, b, resealPlainPending), Source: "own", ExpiresAt: time.Now().Add(time.Hour)}, time.Now()))
	_, err = st.CreateBreakGlassCode(ctx, store.BreakGlassCode{Label: "Lab 1", App: "lab", Role: "user", TokenEnc: sealWith(t, b, resealPlainCard), TokenHash: "h1"})
	must(err)
	return st
}

// rotationPlain are rotationWorld's secrets, by column, sorted.
var rotationPlain = map[string][]string{
	"totp_secrets.secret":         {resealPlainTOTP, resealPlainTOTP + "B"},
	"totp_pending.secret":         {resealPlainPending},
	"break_glass_codes.token_enc": {resealPlainCard},
}

func sealWith(t *testing.T, b *secretbox.Box, s string) string {
	t.Helper()
	v, err := b.Seal(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// sealedValues reads every stored sealed value.
func sealedValues(t *testing.T, st store.Store) []store.SealedValue {
	t.Helper()
	v, err := st.SealedValues(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// opensWith checks that every stored secret opens with key alone and that
// none was lost or changed: the plaintexts by column are rotationPlain's.
func opensWith(t *testing.T, st store.Store, key []byte) {
	t.Helper()
	b, _ := secretbox.New(key)
	got := map[string][]string{}
	for _, v := range sealedValues(t, st) {
		plain, err := b.Open(v.Value)
		if err != nil {
			t.Errorf("a value in %s does not open with the key: %v", v.Column, err)
			continue
		}
		got[v.Column] = append(got[v.Column], plain)
	}
	for col, want := range rotationPlain {
		sort.Strings(got[col])
		if strings.Join(got[col], ",") != strings.Join(want, ",") {
			t.Errorf("%s holds %q, want %q", col, got[col], want)
		}
	}
}

// startWith runs New on st with the given keys, capturing the log.
func startWith(t *testing.T, st store.Store, current, previous []byte) (*Server, string, error) {
	t.Helper()
	base, _ := testServer(t)
	cfg := *base.cfg
	cfg.DataEncryptionKey, cfg.DataEncryptionKeyPrevious = current, previous
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	srv, err := New(&cfg, st, newCaptureSender())
	return srv, logged.String(), err
}

// noKeyMaterial fails if text carries any of the keys or stored secrets.
func noKeyMaterial(t *testing.T, what, text string) {
	t.Helper()
	for _, k := range [][]byte{rotationOldKey, rotationNewKey, rotationThirdKey} {
		if strings.Contains(text, string(k)) || strings.Contains(text, hex.EncodeToString(k)) {
			t.Errorf("%s carries a key: %q", what, text)
		}
	}
	for _, s := range []string{resealPlainTOTP, resealPlainPending, resealPlainCard, "v1:"} {
		if strings.Contains(text, s) {
			t.Errorf("%s carries a stored secret: %q", what, text)
		}
	}
}

// A full rotation of DATA_ENCRYPTION_KEY: a start with the new key and the
// old one as DATA_ENCRYPTION_KEY_PREVIOUS seals every stored secret again
// with the new key, losing none, logs the counts and never a key or a
// value, and from then on refuses a value sealed with the old key. A start
// with the previous key still set changes nothing and says it is not
// needed; a start without it serves. A start on the old key alone is then
// refused.
func TestKeyRotationFullCycle(t *testing.T) {
	st := rotationWorld(t, rotationOldKey)
	srv, logged, err := startWith(t, st, rotationNewKey, rotationOldKey)
	if err != nil {
		t.Fatal(err)
	}
	opensWith(t, st, rotationNewKey)
	if !strings.Contains(logged, "secrets: 4 stored secrets (2 in totp_secrets.secret, 1 in totp_pending.secret, 1 in break_glass_codes.token_enc) were sealed with DATA_ENCRYPTION_KEY_PREVIOUS and have been sealed again with DATA_ENCRYPTION_KEY") {
		t.Errorf("start log = %q", logged)
	}
	noKeyMaterial(t, "the start log", logged)
	if srv.secrets.Rotating() {
		t.Error("the keyring still opens with the previous key after the re-seal")
	}
	old, _ := secretbox.New(rotationOldKey)
	if _, err := srv.secrets.Open(sealWith(t, old, "late")); err == nil {
		t.Error("after the re-seal the gateway opens a value sealed with the previous key")
	}

	before := sealedValues(t, st)
	_, logged, err = startWith(t, st, rotationNewKey, rotationOldKey)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged, "DATA_ENCRYPTION_KEY_PREVIOUS is not needed") || strings.Contains(logged, "sealed again") {
		t.Errorf("second start log = %q", logged)
	}
	if after := sealedValues(t, st); !equalSealed(before, after) {
		t.Error("a start with nothing to seal again rewrote a value")
	}
	if _, _, err := startWith(t, st, rotationNewKey, nil); err != nil {
		t.Fatalf("a start after the previous key was removed = %v", err)
	}
	if _, _, err := startWith(t, st, rotationOldKey, nil); err == nil {
		t.Error("a start on the replaced key alone was accepted")
	}
	opensWith(t, st, rotationNewKey)
}

func equalSealed(a, b []store.SealedValue) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// interruptedRotation is a store whose re-seal stops after `after` values,
// as a start stopped part-way would.
type interruptedRotation struct {
	store.Store
	after int
}

var errPowerLost = errors.New("power lost")

func (s interruptedRotation) RotateSealed(ctx context.Context, reseal func(string, string) (string, bool, error)) error {
	n := 0
	return s.Store.RotateSealed(ctx, func(column, value string) (string, bool, error) {
		if n++; n > s.after {
			return "", false, errPowerLost
		}
		return reseal(column, value)
	})
}

// A re-seal that stops part-way writes nothing, keeps the previous key, and
// the next start seals every value again, losing none.
func TestKeyRotationResumesAfterAnInterruptedReseal(t *testing.T) {
	st := rotationWorld(t, rotationOldKey)
	before := sealedValues(t, st)
	keys := keyring(t, rotationNewKey, rotationOldKey)
	var lines []string
	err := rotateSealed(context.Background(), interruptedRotation{st, 2}, keys, captureLogf(&lines))
	if !errors.Is(err, errPowerLost) {
		t.Fatalf("an interrupted re-seal = %v", err)
	}
	if !equalSealed(before, sealedValues(t, st)) {
		t.Fatal("an interrupted re-seal wrote some values")
	}
	if !keys.Rotating() {
		t.Error("an interrupted re-seal dropped the previous key")
	}
	if len(lines) != 0 {
		t.Errorf("an interrupted re-seal logged %q", lines)
	}
	opensWith(t, st, rotationOldKey)

	// The restart, through New, completes it.
	if _, _, err := startWith(t, st, rotationNewKey, rotationOldKey); err != nil {
		t.Fatal(err)
	}
	opensWith(t, st, rotationNewKey)
}

// A value that opens with neither key stops the start, before anything is
// written: with the wrong DATA_ENCRYPTION_KEY and no previous key, with the
// wrong previous key during a rotation, and when one value among others the
// previous key opens was sealed with a third key. The refusal names the
// table and column with a count, never a key or a value.
func TestKeyRotationRefusesAWrongKey(t *testing.T) {
	for _, c := range []struct {
		name              string
		current, previous []byte
		want              string
	}{
		{"wrong key", rotationThirdKey, nil, "values (2 in totp_secrets.secret, 1 in totp_pending.secret, 1 in break_glass_codes.token_enc) do not open with DATA_ENCRYPTION_KEY"},
		{"wrong previous key", rotationNewKey, rotationThirdKey, "open with neither DATA_ENCRYPTION_KEY nor DATA_ENCRYPTION_KEY_PREVIOUS"},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := rotationWorld(t, rotationOldKey)
			before := sealedValues(t, st)
			_, logged, err := startWith(t, st, c.current, c.previous)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("start = %v, want a refusal with %q", err, c.want)
			}
			noKeyMaterial(t, "the refusal", err.Error())
			noKeyMaterial(t, "the start log", logged)
			if !equalSealed(before, sealedValues(t, st)) {
				t.Error("a refused start wrote a value")
			}
		})
	}

	t.Run("one value sealed with a third key", func(t *testing.T) {
		st := rotationWorld(t, rotationOldKey)
		third, _ := secretbox.New(rotationThirdKey)
		if _, err := st.CreateBreakGlassCode(context.Background(), store.BreakGlassCode{Label: "Lab 2", App: "lab", Role: "user", TokenEnc: sealWith(t, third, "x"), TokenHash: "h2"}); err != nil {
			t.Fatal(err)
		}
		before := sealedValues(t, st)
		_, _, err := startWith(t, st, rotationNewKey, rotationOldKey)
		if err == nil || !strings.Contains(err.Error(), "values (1 in break_glass_codes.token_enc) open with neither") {
			t.Fatalf("start = %v", err)
		}
		if !equalSealed(before, sealedValues(t, st)) {
			t.Error("a refused start sealed some values again")
		}
	})
}
