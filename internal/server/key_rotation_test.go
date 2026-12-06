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
	v, err := st.SealedValues(context.Background(), time.Now())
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
	if !strings.Contains(logged, "WARNING secrets: this start will re-seal 4 values under a DATA_ENCRYPTION_KEY that opens none of them today") {
		t.Errorf("the start did not say it re-seals under a key that opens nothing yet: %q", logged)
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
	srv, logged, err = startWith(t, st, rotationNewKey, rotationOldKey)
	if err != nil {
		t.Fatal(err)
	}
	if srv.secrets.Rotating() {
		t.Error("a start that needs no previous key still opens with it")
	}
	if !strings.Contains(logged, "no stored secret needs DATA_ENCRYPTION_KEY_PREVIOUS") || strings.Contains(logged, "sealed again") || strings.Contains(logged, "WARNING") {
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

func (s interruptedRotation) RotateSealed(ctx context.Context, now time.Time, keyCheck string, reseal func(string, string) (string, bool, error)) error {
	n := 0
	return s.Store.RotateSealed(ctx, now, keyCheck, func(column, value string) (string, bool, error) {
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
	err := rotateSealed(context.Background(), interruptedRotation{st, 2}, keys, time.Now(), captureLogf(&lines))
	if !errors.Is(err, errPowerLost) {
		t.Fatalf("an interrupted re-seal = %v", err)
	}
	if !equalSealed(before, sealedValues(t, st)) {
		t.Fatal("an interrupted re-seal wrote some values")
	}
	if !keys.Rotating() {
		t.Error("an interrupted re-seal dropped the previous key")
	}
	for _, l := range lines {
		if strings.Contains(l, "sealed again") {
			t.Errorf("an interrupted re-seal says it sealed secrets again: %q", l)
		}
	}
	opensWith(t, st, rotationOldKey)
	if _, ok, _ := st.KeyCheck(context.Background()); ok {
		t.Error("an interrupted re-seal stored the key check")
	}

	// The restart, through New, completes it.
	if _, _, err := startWith(t, st, rotationNewKey, rotationOldKey); err != nil {
		t.Fatal(err)
	}
	opensWith(t, st, rotationNewKey)
}

// keyCheckOpensWith reports whether the stored key check opens with key.
func keyCheckOpensWith(t *testing.T, st store.Store, key []byte) bool {
	t.Helper()
	v, ok, err := st.KeyCheck(context.Background())
	if err != nil || !ok {
		t.Fatalf("key check = %v, %v", ok, err)
	}
	b, _ := secretbox.New(key)
	plain, err := b.Open(v)
	return err == nil && plain == keyCheckText
}

// emptyWorld is a database with no stored secrets.
func emptyWorld(t *testing.T) *store.SQLite {
	t.Helper()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// mustStart starts the gateway on st, failing the test on a refusal.
func mustStart(t *testing.T, st store.Store, current, previous []byte) string {
	t.Helper()
	_, logged, err := startWith(t, st, current, previous)
	if err != nil {
		t.Fatalf("start = %v", err)
	}
	return logged
}

// refused starts the gateway on st and checks that the start is refused
// with want, writes nothing, and names no key or value.
func refused(t *testing.T, st store.Store, current, previous []byte, want string) {
	t.Helper()
	before := sealedValues(t, st)
	check, hadCheck, _ := st.KeyCheck(context.Background())
	_, logged, err := startWith(t, st, current, previous)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("start = %v, want a refusal with %q", err, want)
	}
	noKeyMaterial(t, "the refusal", err.Error())
	noKeyMaterial(t, "the start log", logged)
	after, hasCheck, _ := st.KeyCheck(context.Background())
	if !equalSealed(before, sealedValues(t, st)) || after != check || hasCheck != hadCheck {
		t.Error("a refused start wrote a value or the key check")
	}
}

const (
	refusedNoRotation = "the key check does not open with DATA_ENCRYPTION_KEY, so it is not the key the gateway last ran with"
	refusedRotation   = "the key check opens with neither DATA_ENCRYPTION_KEY nor DATA_ENCRYPTION_KEY_PREVIOUS"
	refusedBootstrap  = "there is no key check yet, and none of the"
)

// The key check decides whether DATA_ENCRYPTION_KEY is right. A start whose
// key does not open it is refused, with or without a stored secret, and so
// is a rotation whose previous key does not open it while it is still
// sealed with the previous key. Once a rotation has sealed it again with
// the new key, a start with the new key starts whatever
// DATA_ENCRYPTION_KEY_PREVIOUS holds.
func TestKeyCheckRefusesWrongKeys(t *testing.T) {
	t.Run("wrong key, no rotation", func(t *testing.T) {
		st := rotationWorld(t, rotationOldKey)
		mustStart(t, st, rotationOldKey, nil)
		refused(t, st, rotationThirdKey, nil, refusedNoRotation)
	})
	t.Run("wrong key, no stored secret", func(t *testing.T) {
		st := emptyWorld(t)
		mustStart(t, st, rotationOldKey, nil)
		refused(t, st, rotationNewKey, nil, refusedNoRotation)
	})
	t.Run("wrong previous key while the key check is under it", func(t *testing.T) {
		st := rotationWorld(t, rotationOldKey)
		mustStart(t, st, rotationOldKey, nil)
		refused(t, st, rotationNewKey, rotationThirdKey, refusedRotation)
	})
	t.Run("any previous key once the key check is sealed again", func(t *testing.T) {
		st := rotationWorld(t, rotationOldKey)
		mustStart(t, st, rotationOldKey, nil)
		mustStart(t, st, rotationNewKey, rotationOldKey)
		if !keyCheckOpensWith(t, st, rotationNewKey) {
			t.Fatal("the rotation did not seal the key check again")
		}
		mustStart(t, st, rotationNewKey, rotationThirdKey)
		refused(t, st, rotationOldKey, nil, refusedNoRotation)
		opensWith(t, st, rotationNewKey)
	})
}

// Every key-check refusal says how to recover from a damaged key check,
// and doing so loses nothing: with the right key and the key check deleted,
// the next start makes a new one from the secrets that open.
func TestKeyCheckDamagedRecovers(t *testing.T) {
	for _, rotating := range []bool{false, true} {
		if err := keyCheckRefusal(rotating); !strings.HasSuffix(err.Error(), "If both keys are right, the key check may be damaged: with the gateway stopped, delete the key_check row and start again") {
			t.Errorf("rotating %v: refusal = %q", rotating, err)
		}
	}
	st := rotationWorld(t, rotationOldKey)
	mustStart(t, st, rotationOldKey, nil)
	// A damaged key check: one sealed with another key.
	third, _ := secretbox.New(rotationThirdKey)
	if err := st.RotateSealed(context.Background(), time.Now(), sealWith(t, third, keyCheckText), nil); err != nil {
		t.Fatal(err)
	}
	refused(t, st, rotationOldKey, nil, "If both keys are right, the key check may be damaged")
	if err := st.DeleteKeyCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	mustStart(t, st, rotationOldKey, nil)
	if !keyCheckOpensWith(t, st, rotationOldKey) {
		t.Error("no new key check")
	}
	opensWith(t, st, rotationOldKey)
}

// A lost key: with the key check deleted, the start refuses and names the
// columns no key opens; with those rows deleted, it starts.
func TestKeyCheckLostKeyRecovery(t *testing.T) {
	st := rotationWorld(t, rotationOldKey)
	mustStart(t, st, rotationOldKey, nil)
	if err := st.DeleteKeyCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	refused(t, st, rotationNewKey, nil, refusedBootstrap+" 4 sealed values (2 in totp_secrets.secret, 1 in totp_pending.secret, 1 in break_glass_codes.token_enc)")
	ctx := context.Background()
	for _, e := range []string{"a@example.com", "b@example.com"} {
		if err := st.DeleteTOTPSecret(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DeleteTOTPPending(ctx, 7); err != nil {
		t.Fatal(err)
	}
	card, _, _ := st.LookupBreakGlassByTokenHash(ctx, "h1")
	if err := st.RevokeBreakGlassCode(ctx, card.ID); err != nil {
		t.Fatal(err)
	}
	mustStart(t, st, rotationNewKey, nil)
	if !keyCheckOpensWith(t, st, rotationNewKey) {
		t.Error("no new key check")
	}
}

// The reviewer's case: one stored secret that no key opens, a rotation,
// and a restart before DATA_ENCRYPTION_KEY_PREVIOUS is removed. Nothing has
// changed, so the restart starts, and logs the orphan.
func TestKeyRotationOrphanSurvivesARestartMidRotation(t *testing.T) {
	st := rotationWorld(t, rotationOldKey)
	mustStart(t, st, rotationOldKey, nil)
	third, _ := secretbox.New(rotationThirdKey)
	if _, err := st.CreateBreakGlassCode(context.Background(), store.BreakGlassCode{Label: "Lab 2", App: "lab", Role: "user", TokenEnc: sealWith(t, third, "orphan"), TokenHash: "h2"}); err != nil {
		t.Fatal(err)
	}
	mustStart(t, st, rotationNewKey, rotationOldKey)
	logged := mustStart(t, st, rotationNewKey, rotationOldKey)
	if !strings.Contains(logged, "1 sealed values (1 in break_glass_codes.token_enc) open with neither") {
		t.Errorf("restart log = %q", logged)
	}
	mustStart(t, st, rotationNewKey, nil)
}

// A database whose only stored secret opens with no key starts, once it
// has a key check, and logs the orphan.
func TestKeyCheckSoleOrphanStarts(t *testing.T) {
	st := emptyWorld(t)
	mustStart(t, st, rotationNewKey, nil)
	third, _ := secretbox.New(rotationThirdKey)
	if err := st.SetTOTPSecret(context.Background(), "a@example.com", sealWith(t, third, "x")); err != nil {
		t.Fatal(err)
	}
	logged := mustStart(t, st, rotationNewKey, nil)
	if !strings.Contains(logged, "1 sealed values (1 in totp_secrets.secret) do not open with DATA_ENCRYPTION_KEY") {
		t.Errorf("start log = %q", logged)
	}
}

// At the first start after the upgrade, a database without a key check
// gets one sealed with DATA_ENCRYPTION_KEY when some stored secret opens
// with it or with the previous key, or when none is stored. When secrets
// are stored and not one opens with either key, the key is wrong at the
// upgrade: the start is refused and no key check is made.
func TestKeyCheckBootstrap(t *testing.T) {
	t.Run("the key opens the stored secrets", func(t *testing.T) {
		st := rotationWorld(t, rotationOldKey)
		logged := mustStart(t, st, rotationOldKey, nil)
		if !keyCheckOpensWith(t, st, rotationOldKey) || !strings.Contains(logged, "secrets: the key check has been made with DATA_ENCRYPTION_KEY") {
			t.Errorf("no key check made: %q", logged)
		}
		opensWith(t, st, rotationOldKey)
	})
	t.Run("an orphan beside secrets the key opens", func(t *testing.T) {
		st := rotationWorld(t, rotationOldKey)
		third, _ := secretbox.New(rotationThirdKey)
		if err := st.SetTOTPSecret(context.Background(), "c@example.com", sealWith(t, third, "x")); err != nil {
			t.Fatal(err)
		}
		mustStart(t, st, rotationOldKey, nil)
		if !keyCheckOpensWith(t, st, rotationOldKey) {
			t.Error("no key check made")
		}
	})
	t.Run("with a rotation", func(t *testing.T) {
		st := rotationWorld(t, rotationOldKey)
		mustStart(t, st, rotationNewKey, rotationOldKey)
		if !keyCheckOpensWith(t, st, rotationNewKey) {
			t.Error("the key check was not made with the new key")
		}
		opensWith(t, st, rotationNewKey)
	})
	t.Run("no stored secret", func(t *testing.T) {
		st := emptyWorld(t)
		mustStart(t, st, rotationOldKey, nil)
		if !keyCheckOpensWith(t, st, rotationOldKey) {
			t.Error("no key check made")
		}
	})
	t.Run("only secrets held in clear", func(t *testing.T) {
		st := emptyWorld(t)
		if err := st.SetTOTPSecret(context.Background(), "a@example.com", "JBSWY3DPEHPK3PXP"); err != nil {
			t.Fatal(err)
		}
		mustStart(t, st, rotationOldKey, nil)
	})
	t.Run("the wrong key at the upgrade", func(t *testing.T) {
		st := rotationWorld(t, rotationOldKey)
		refused(t, st, rotationThirdKey, nil, refusedBootstrap+" 4 sealed values (2 in totp_secrets.secret, 1 in totp_pending.secret, 1 in break_glass_codes.token_enc) opens with DATA_ENCRYPTION_KEY, so the key is wrong")
	})
	t.Run("the wrong keys at the upgrade, during a rotation", func(t *testing.T) {
		st := rotationWorld(t, rotationOldKey)
		refused(t, st, rotationNewKey, rotationThirdKey, refusedBootstrap+" 4 sealed values (2 in totp_secrets.secret, 1 in totp_pending.secret, 1 in break_glass_codes.token_enc) opens with DATA_ENCRYPTION_KEY or DATA_ENCRYPTION_KEY_PREVIOUS")
	})
}

// A database restored from a backup taken before a rotation has its key
// check, like its secrets, sealed with the old key. A start with the new
// key alone is refused; with the old key as DATA_ENCRYPTION_KEY_PREVIOUS,
// as the documentation says, it starts and seals everything again.
func TestKeyCheckBackupRestore(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "auth.db")
	st, err := store.OpenSQLite(live)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := secretbox.New(rotationOldKey)
	if err := st.SetTOTPSecret(context.Background(), "a@example.com", sealWith(t, b, resealPlainTOTP)); err != nil {
		t.Fatal(err)
	}
	mustStart(t, st, rotationOldKey, nil)
	st.Close()
	backup, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}
	// The rotation on the live database.
	st, err = store.OpenSQLite(live)
	if err != nil {
		t.Fatal(err)
	}
	mustStart(t, st, rotationNewKey, rotationOldKey)
	mustStart(t, st, rotationNewKey, nil)
	st.Close()

	restored := filepath.Join(dir, "restored.db")
	if err := os.WriteFile(restored, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err = store.OpenSQLite(restored)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	refused(t, st, rotationNewKey, nil, refusedNoRotation)
	mustStart(t, st, rotationNewKey, rotationOldKey)
	if !keyCheckOpensWith(t, st, rotationNewKey) {
		t.Error("the restored key check was not sealed again")
	}
	mustStart(t, st, rotationNewKey, nil)
}

// A value that no key opens, among others that do, does not stop the
// start: it is logged by column with a count, never the value, left byte
// for byte, and refused where it is used. So is a value held in clear.
// During a rotation, the values the previous key opens are sealed again
// around it.
func TestKeyRotationOrphanDoesNotStopTheStart(t *testing.T) {
	third, _ := secretbox.New(rotationThirdKey)
	for _, c := range []struct {
		name              string
		current, previous []byte
		world             []byte
		want              string
	}{
		{"no rotation", rotationOldKey, nil, rotationOldKey, "ERROR secrets: 1 sealed values (1 in break_glass_codes.token_enc) do not open with DATA_ENCRYPTION_KEY; they were left as they are"},
		{"during a rotation", rotationNewKey, rotationOldKey, rotationOldKey, "ERROR secrets: 1 sealed values (1 in break_glass_codes.token_enc) open with neither DATA_ENCRYPTION_KEY nor DATA_ENCRYPTION_KEY_PREVIOUS; they were left as they are"},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := rotationWorld(t, c.world)
			ctx := context.Background()
			orphan := sealWith(t, third, "orphan")
			if _, err := st.CreateBreakGlassCode(ctx, store.BreakGlassCode{Label: "Lab 2", App: "lab", Role: "user", TokenEnc: orphan, TokenHash: "h2"}); err != nil {
				t.Fatal(err)
			}
			if err := st.SetTOTPSecret(ctx, "clear@example.com", "JBSWY3DPEHPK3PXP"); err != nil {
				t.Fatal(err)
			}
			srv, logged, err := startWith(t, st, c.current, c.previous)
			if err != nil {
				t.Fatalf("a start with one orphan = %v", err)
			}
			if !strings.Contains(logged, c.want) || !strings.Contains(logged, "ERROR secrets: 1 values (1 in totp_secrets.secret) are not sealed; they were left as they are") {
				t.Errorf("start log = %q", logged)
			}
			if strings.Contains(logged, orphan) || strings.Contains(logged, "JBSWY3DPEHPK3PXP") {
				t.Errorf("the start log carries a stored value: %q", logged)
			}
			if c.previous != nil && !strings.Contains(logged, "4 stored secrets (") {
				t.Errorf("the rotation did not seal the readable values again: %q", logged)
			}
			card, _, _ := st.LookupBreakGlassByTokenHash(ctx, "h2")
			plain, _, _ := st.GetTOTPSecret(ctx, "clear@example.com")
			if card.TokenEnc != orphan || plain != "JBSWY3DPEHPK3PXP" {
				t.Error("a value no key opens, or one in clear, was rewritten")
			}
			if _, err := srv.secrets.Open(orphan); err == nil {
				t.Error("the orphan opens")
			}
		})
	}
}

// Expired pending secrets and withdrawn cards' codes are never opened again,
// so the start-up check passes over them: even when every one of them was
// sealed with another key, they neither stop the start nor are logged.
func TestKeyRotationSkipsRowsNeverOpenedAgain(t *testing.T) {
	st := rotationWorld(t, rotationOldKey)
	ctx := context.Background()
	third, _ := secretbox.New(rotationThirdKey)
	if err := st.SaveTOTPPending(ctx, store.TOTPPending{SessionID: 8, Email: "b@example.com", Secret: sealWith(t, third, "p"), Source: "own", ExpiresAt: time.Now().Add(-time.Minute)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateBreakGlassCode(ctx, store.BreakGlassCode{Label: "Lab 3", App: "lab", Role: "user", TokenEnc: sealWith(t, third, "c"), TokenHash: "h3"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeBreakGlassCode(ctx, id); err != nil {
		t.Fatal(err)
	}
	_, logged, err := startWith(t, st, rotationOldKey, nil)
	if err != nil || strings.Contains(logged, "ERROR secrets") {
		t.Fatalf("start = %v, log %q", err, logged)
	}
}

// The derived key's re-seal runs before the start-up check, so a database
// still holding only values sealed with the key derived from SESSION_SECRET
// starts, with every value sealed again with DATA_ENCRYPTION_KEY and none
// reported as opening with no key.
func TestStartResealsDerivedValuesBeforeTheCheck(t *testing.T) {
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	base, _ := testServer(t)
	derived, _ := secretbox.New(secretbox.DeriveKey(base.cfg.SessionSecret))
	if err := st.SetTOTPSecret(context.Background(), "a@example.com", sealWith(t, derived, resealPlainTOTP)); err != nil {
		t.Fatal(err)
	}
	_, logged, err := startWith(t, st, rotationNewKey, nil)
	if err != nil {
		t.Fatalf("a start on a derived-key database = %v", err)
	}
	if strings.Contains(logged, "ERROR secrets") {
		t.Errorf("start log = %q", logged)
	}
	b, _ := secretbox.New(rotationNewKey)
	v, _, _ := st.GetTOTPSecret(context.Background(), "a@example.com")
	if got, err := b.Open(v); err != nil || got != resealPlainTOTP {
		t.Errorf("the derived-key value was not sealed again: %v", err)
	}
}
