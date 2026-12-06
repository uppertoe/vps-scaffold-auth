package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// keyCheckText is the fixed text the key check seals. It is not a secret:
// the key check shows only which key sealed it.
const keyCheckText = "vps-auth key check v1"

// rotateSealed checks, at every start and before anything is served, that
// DATA_ENCRYPTION_KEY is the key the gateway last ran with, and completes a
// rotation of it (ASVS V11.2.2, G77).
//
// The check is definitive, not a count: the key check (store.KeyCheck) is
// keyCheckText sealed with the key the gateway last ran with.
//
//   - It opens with DATA_ENCRYPTION_KEY: the key is right. A stored secret
//     that opens only with DATA_ENCRYPTION_KEY_PREVIOUS is sealed again with
//     DATA_ENCRYPTION_KEY.
//   - It opens only with DATA_ENCRYPTION_KEY_PREVIOUS: a rotation is under
//     way. Every stored secret that opens only with the previous key, and
//     the key check, are sealed again with DATA_ENCRYPTION_KEY.
//   - It opens with neither: the start is refused, naming the settings to
//     check and never a value.
//
// Either way the re-seal is one transaction, so a start that stops part-way
// leaves everything as it was and the next start does it all again. Once it
// has committed, the keyring drops the previous key, and from then on a
// value sealed with it is refused.
//
// A database without a key check, at the first start after the upgrade
// that adds it, gets one sealed with DATA_ENCRYPTION_KEY, provided that
// some stored secret opens with DATA_ENCRYPTION_KEY or
// DATA_ENCRYPTION_KEY_PREVIOUS, or that none is stored (bootstrapAllowed).
// When secrets are stored and not one opens with either key, the key is
// wrong at the upgrade, and the start is refused.
//
// Nothing else refuses a start. A stored secret that opens with no key, or
// is held in clear, is logged by column with a count at each start, left as
// it is, and refused where it is used (an administrator's step, a card's
// sheet), as before: refusing to start over one such value would also shut
// out every break-glass card. Only live rows are considered: an expired
// pending secret and a withdrawn card's code are never opened again
// (store.SealedValues).
//
// It logs counts only, never a value or a key.
func rotateSealed(ctx context.Context, st store.Store, keys *secretbox.Keyring, now time.Time, logf func(string, ...any)) error {
	values, err := st.SealedValues(ctx, now)
	if err != nil {
		return fmt.Errorf("stored secrets: %w", err)
	}
	state := classifySealed(values, keys, nil)
	check, hasCheck, err := st.KeyCheck(ctx)
	if err != nil {
		return fmt.Errorf("stored secrets: %w", err)
	}
	var newCheck string // the key check to store, if any
	if hasCheck {
		which, ok := openKeyCheck(keys, check)
		if !ok {
			return keyCheckRefusal(keys.Rotating())
		}
		if which == secretbox.Previous {
			if newCheck, err = keys.Seal(keyCheckText); err != nil {
				return fmt.Errorf("stored secrets: %w", err)
			}
		}
	} else {
		if !state.bootstrapAllowed() {
			return bootstrapRefusal(state, keys.Rotating())
		}
		if newCheck, err = keys.Seal(keyCheckText); err != nil {
			return fmt.Errorf("stored secrets: %w", err)
		}
	}
	for _, line := range state.warnings(keys.Rotating()) {
		logf("ERROR secrets: %s", line)
	}
	if !keys.Rotating() || state.previous == 0 {
		if newCheck != "" {
			if err := st.RotateSealed(ctx, now, newCheck, nil); err != nil {
				return fmt.Errorf("stored secrets: %w", err)
			}
			if hasCheck {
				logf("secrets: the key check has been sealed again with DATA_ENCRYPTION_KEY")
			} else {
				logf("secrets: the key check has been made with DATA_ENCRYPTION_KEY")
			}
		}
		if keys.Rotating() {
			logf("secrets: no stored secret needs DATA_ENCRYPTION_KEY_PREVIOUS; remove it at the next deploy")
			keys.Retire()
		}
		return nil
	}
	if line := state.newKeyNotice(); line != "" {
		logf("WARNING secrets: %s", line)
	}
	resealed := 0
	err = st.RotateSealed(ctx, now, newCheck, func(column, value string) (string, bool, error) {
		plain, which, err := keys.OpenWhich(value)
		if err != nil || which == secretbox.Current {
			// One that opens with no key was counted above, and is left
			// as it is.
			return value, false, nil
		}
		sealed, err := keys.Seal(plain)
		if err != nil {
			return "", false, fmt.Errorf("sealing a stored secret again: %w", err)
		}
		resealed++
		return sealed, true, nil
	})
	if err != nil {
		return fmt.Errorf("stored secrets: %w", err)
	}
	keys.Retire()
	logf("secrets: %d stored secrets (%s) were sealed with DATA_ENCRYPTION_KEY_PREVIOUS and have been sealed again with DATA_ENCRYPTION_KEY; every one of them now opens with DATA_ENCRYPTION_KEY, so remove DATA_ENCRYPTION_KEY_PREVIOUS at the next deploy",
		resealed, byColumn(state.previousIn))
	return nil
}

// openKeyCheck opens the key check, reporting which key opened it; ok is
// false when neither does, or when it does not hold keyCheckText.
func openKeyCheck(keys *secretbox.Keyring, sealed string) (secretbox.Key, bool) {
	plain, which, err := keys.OpenWhich(sealed)
	return which, err == nil && plain == keyCheckText
}

// keyCheckDamaged ends every key-check refusal: the way out when the keys
// are right and the key check itself is damaged.
const keyCheckDamaged = " If both keys are right, the key check may be damaged: with the gateway stopped, delete the key_check row and start again"

// keyCheckRefusal is the error for a key check that opens with neither key.
func keyCheckRefusal(rotating bool) error {
	if rotating {
		return errors.New("stored secrets: the key check opens with neither DATA_ENCRYPTION_KEY nor DATA_ENCRYPTION_KEY_PREVIOUS, so the gateway does not start: one of them must be the key the gateway last ran with, which during a rotation is DATA_ENCRYPTION_KEY_PREVIOUS." + keyCheckDamaged)
	}
	return errors.New("stored secrets: the key check does not open with DATA_ENCRYPTION_KEY, so it is not the key the gateway last ran with and the gateway does not start: set DATA_ENCRYPTION_KEY to that key, or, to rotate it or to start on a database restored from an older backup, set DATA_ENCRYPTION_KEY_PREVIOUS to the key that database was sealed with." + keyCheckDamaged)
}

// bootstrapRefusal is the error for a database without a key check whose
// stored secrets all fail to open (bootstrapAllowed).
func bootstrapRefusal(s sealedState, rotating bool) error {
	keys := "DATA_ENCRYPTION_KEY"
	if rotating {
		keys = "DATA_ENCRYPTION_KEY or DATA_ENCRYPTION_KEY_PREVIOUS"
	}
	return fmt.Errorf("stored secrets: there is no key check yet, and none of the %d sealed values (%s) opens with %s, so the key is wrong and the gateway does not start: set DATA_ENCRYPTION_KEY to the key these secrets were sealed with",
		total(s.unreadable), byColumn(s.unreadable), keys)
}

// sealedState counts the stored secrets in live rows by the key they open
// with.
type sealedState struct {
	current, previous, derived int
	previousIn                 map[string]int // column: values opening only with the previous key
	unreadable                 map[string]int // column: sealed values opening with no key
	unsealed                   map[string]int // column: values held in clear
}

// classifySealed sorts values by the key they open with: the current key,
// the previous key, derived (when not nil; for -check-config before the
// derived key's re-seal has run, which counts as the current key once that
// start has run it), no key, or none needed because the value is in clear.
func classifySealed(values []store.SealedValue, keys *secretbox.Keyring, derived *secretbox.Box) sealedState {
	s := sealedState{previousIn: map[string]int{}, unreadable: map[string]int{}, unsealed: map[string]int{}}
	for _, v := range values {
		_, which, err := keys.OpenWhich(v.Value)
		switch {
		case err == nil && which == secretbox.Current:
			s.current++
		case err == nil:
			s.previous++
			s.previousIn[v.Column]++
		case errors.Is(err, secretbox.ErrNotSealed):
			s.unsealed[v.Column]++
		case derived != nil && openable(derived, v.Value):
			s.derived++
		default:
			s.unreadable[v.Column]++
		}
	}
	return s
}

func openable(b *secretbox.Box, v string) bool {
	_, err := b.Open(v)
	return err == nil
}

func total(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

// bootstrapAllowed reports whether a database without a key check may get
// one sealed with the current key: some sealed value opens with the current
// key, the previous key, or (for -check-config, before that re-seal has
// run) the derived key, or no sealed value is stored at all. Values held in
// clear count for neither.
func (s sealedState) bootstrapAllowed() bool {
	return s.current+s.previous+s.derived > 0 || total(s.unreadable) == 0
}

// warnings are the lines on values that are left as they are and refused
// where they are used: those that open with no key, and those held in clear.
func (s sealedState) warnings(rotating bool) []string {
	var out []string
	if n := total(s.unreadable); n > 0 {
		keys := "do not open with DATA_ENCRYPTION_KEY"
		if rotating {
			keys = "open with neither DATA_ENCRYPTION_KEY nor DATA_ENCRYPTION_KEY_PREVIOUS"
		}
		out = append(out, fmt.Sprintf("%d sealed values (%s) %s; they were left as they are, and each is refused where it is used", n, byColumn(s.unreadable), keys))
	}
	if n := total(s.unsealed); n > 0 {
		out = append(out, fmt.Sprintf("%d values (%s) are not sealed; they were left as they are, and each is refused where it is used", n, byColumn(s.unsealed)))
	}
	return out
}

// newKeyNotice is the line for a rotation whose new key opens none of the
// stored secrets yet, as a new key never does: it names what the start does,
// so that a mistyped but well-formed DATA_ENCRYPTION_KEY is seen before the
// previous key is removed. It is never a refusal.
func (s sealedState) newKeyNotice() string {
	if s.current > 0 || s.previous == 0 {
		return ""
	}
	return fmt.Sprintf("this start will re-seal %d values under a DATA_ENCRYPTION_KEY that opens none of them today; check that it is the new key recorded in the server's secrets before removing DATA_ENCRYPTION_KEY_PREVIOUS", s.previous)
}

// byColumn lists counts by column, in the order of SealedColumns.
func byColumn(m map[string]int) string {
	var parts []string
	for _, col := range store.SealedColumns {
		if n := m[col]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d in %s", n, col))
		}
	}
	return strings.Join(parts, ", ")
}

// CheckSealed is -check-config's view of the stored secrets: it reads the
// database at cfg.SQLitePath read-only, never writing it, opens the key
// check and the stored secrets as a start would, and returns a line on the
// state of the at-rest keys and the warnings a start would log, or the
// error a start would stop with. The error satisfies
// errors.Is(err, fs.ErrNotExist) when there is no database.
func CheckSealed(cfg *config.Config, now time.Time) (string, []string, error) {
	f, err := store.ReadSealedFile(cfg.SQLitePath, now)
	if err != nil {
		return "", nil, err
	}
	keys, err := secretbox.NewKeyring(cfg.DataEncryptionKey, cfg.DataEncryptionKeyPrevious)
	if err != nil {
		return "", nil, err
	}
	var derived *secretbox.Box
	if !f.DerivedResealed {
		// Transitional, with resealDerived: a database a release from
		// before DATA_ENCRYPTION_KEY last ran, whose values the next start
		// seals again.
		if derived, err = secretbox.New(secretbox.DeriveKey(cfg.SessionSecret)); err != nil {
			return "", nil, err
		}
	}
	state := classifySealed(f.Values, keys, derived)
	var line string
	rotating := false
	switch which, ok := openKeyCheck(keys, f.KeyCheck); {
	case !f.HasKeyCheck && !state.bootstrapAllowed():
		return "", nil, bootstrapRefusal(state, keys.Rotating())
	case !f.HasKeyCheck:
		line = "There is no key check yet; the next start makes one with DATA_ENCRYPTION_KEY."
		rotating = keys.Rotating() && state.previous > 0
	case !ok:
		return "", nil, keyCheckRefusal(keys.Rotating())
	case which == secretbox.Previous:
		line = "The key check opens with DATA_ENCRYPTION_KEY_PREVIOUS, so a rotation is under way."
		rotating = true
	default:
		line = "The key check opens with DATA_ENCRYPTION_KEY."
		rotating = keys.Rotating() && state.previous > 0
	}
	warnings := state.warnings(keys.Rotating())
	if n := state.newKeyNotice(); n != "" && rotating {
		warnings = append(warnings, n)
	}
	line += fmt.Sprintf(" %d stored secrets open with DATA_ENCRYPTION_KEY", state.current)
	if state.derived > 0 {
		line += fmt.Sprintf(", and %d with the key derived from SESSION_SECRET, which the next start seals again with DATA_ENCRYPTION_KEY", state.derived)
	}
	switch {
	case keys.Rotating() && state.previous > 0:
		line += fmt.Sprintf(". %d (%s) open only with DATA_ENCRYPTION_KEY_PREVIOUS, and the next start seals them again with DATA_ENCRYPTION_KEY.", state.previous, byColumn(state.previousIn))
	case keys.Rotating() && rotating:
		line += ". The next start seals the key check again with DATA_ENCRYPTION_KEY."
	case keys.Rotating():
		line += ". No stored secret needs DATA_ENCRYPTION_KEY_PREVIOUS, so it can be removed."
	default:
		line += "."
	}
	return line, warnings, nil
}
