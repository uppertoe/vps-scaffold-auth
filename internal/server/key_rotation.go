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

// rotateSealed checks, at every start and before anything is served, the
// stored secrets against the at-rest keys, and completes a rotation of
// DATA_ENCRYPTION_KEY (ASVS V11.2.2, G77). It considers only live rows: an
// expired pending secret and a withdrawn card's code are never opened again
// (store.SealedValues).
//
// It refuses to start only when the keys are plainly wrong (sealedState.
// refusal): sealed values are stored and not one opens with either key, or,
// during a rotation, DATA_ENCRYPTION_KEY_PREVIOUS opens none of them while
// some open with neither key. Any other value that opens with no key, or is
// held in clear, is logged by column with a count and left as it is, and is
// refused where it is used (an administrator's step, a card's sheet), as
// before. Refusing to start over one such value would also shut out every
// break-glass card.
//
// A value that opens only with the previous key is sealed again with
// DATA_ENCRYPTION_KEY, every such value in one transaction, so a start that
// stops part-way leaves every value as it was and the next start does it
// all again. Once that has committed, the keyring drops the previous key,
// and from then on a value sealed with it is refused.
//
// It logs counts only, never a value or a key.
func rotateSealed(ctx context.Context, st store.Store, keys *secretbox.Keyring, now time.Time, logf func(string, ...any)) error {
	values, err := st.SealedValues(ctx, now)
	if err != nil {
		return fmt.Errorf("stored secrets: %w", err)
	}
	state := classifySealed(values, keys, nil)
	if err := state.refusal(keys.Rotating()); err != nil {
		return err
	}
	for _, line := range state.warnings(keys.Rotating()) {
		logf("ERROR secrets: %s", line)
	}
	if !keys.Rotating() {
		return nil
	}
	if state.previous == 0 {
		logf("secrets: no stored secret needs DATA_ENCRYPTION_KEY_PREVIOUS; remove it at the next deploy")
		keys.Retire()
		return nil
	}
	if line := state.newKeyNotice(); line != "" {
		logf("WARNING secrets: %s", line)
	}
	resealed := 0
	err = st.RotateSealed(ctx, now, func(column, value string) (string, bool, error) {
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

// refusal is the error that stops a start because the keys are plainly
// wrong, or nil. It is one of two cases, and values held in clear count
// towards neither:
//
//   - sealed values are stored and not one opens with any key the start
//     holds (the current key, the previous key during a rotation, or, for
//     -check-config before that re-seal has run, the derived key): the
//     current key is wrong, and the previous one too if it is set;
//   - during a rotation, the previous key opens none of the stored secrets
//     while some open with neither key: the previous key is wrong, since
//     the values it should open are the ones nothing opens. Removing
//     DATA_ENCRYPTION_KEY_PREVIOUS lets the gateway start as before.
func (s sealedState) refusal(rotating bool) error {
	n := total(s.unreadable)
	if n == 0 {
		return nil
	}
	if s.current == 0 && s.previous == 0 && s.derived == 0 {
		keys := "DATA_ENCRYPTION_KEY"
		if rotating {
			keys = "DATA_ENCRYPTION_KEY or DATA_ENCRYPTION_KEY_PREVIOUS"
		}
		return fmt.Errorf("stored secrets: none of the %d sealed values (%s) opens with %s, so the key is wrong and the gateway does not start: set DATA_ENCRYPTION_KEY to the key these secrets were sealed with",
			n, byColumn(s.unreadable), keys)
	}
	if rotating && s.previous == 0 {
		return fmt.Errorf("stored secrets: DATA_ENCRYPTION_KEY_PREVIOUS opens none of the stored secrets, and %d (%s) open with neither key, so DATA_ENCRYPTION_KEY_PREVIOUS is wrong and the gateway does not start: set it to the key being replaced, or remove it",
			n, byColumn(s.unreadable))
	}
	return nil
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
// database at cfg.SQLitePath read-only, never writing it, and returns a line
// on the state of the at-rest keys and the warnings a start would log, or
// the error a start would stop with. The error satisfies
// errors.Is(err, fs.ErrNotExist) when there is no database.
func CheckSealed(cfg *config.Config, now time.Time) (string, []string, error) {
	values, derivedDone, err := store.ReadSealedFile(cfg.SQLitePath, now)
	if err != nil {
		return "", nil, err
	}
	keys, err := secretbox.NewKeyring(cfg.DataEncryptionKey, cfg.DataEncryptionKeyPrevious)
	if err != nil {
		return "", nil, err
	}
	var derived *secretbox.Box
	if !derivedDone {
		// Transitional, with resealDerived: a database a release from
		// before DATA_ENCRYPTION_KEY last ran, whose values the next start
		// seals again.
		if derived, err = secretbox.New(secretbox.DeriveKey(cfg.SessionSecret)); err != nil {
			return "", nil, err
		}
	}
	state := classifySealed(values, keys, derived)
	if err := state.refusal(keys.Rotating()); err != nil {
		return "", nil, err
	}
	warnings := state.warnings(keys.Rotating())
	if line := state.newKeyNotice(); line != "" && keys.Rotating() {
		warnings = append(warnings, line)
	}
	line := fmt.Sprintf("%d stored secrets open with DATA_ENCRYPTION_KEY", state.current)
	if state.derived > 0 {
		line += fmt.Sprintf(", and %d with the key derived from SESSION_SECRET, which the next start seals again with DATA_ENCRYPTION_KEY", state.derived)
	}
	switch {
	case keys.Rotating() && state.previous > 0:
		line += fmt.Sprintf(". %d (%s) open only with DATA_ENCRYPTION_KEY_PREVIOUS, and the next start seals them again with DATA_ENCRYPTION_KEY.", state.previous, byColumn(state.previousIn))
	case keys.Rotating():
		line += ". No stored secret needs DATA_ENCRYPTION_KEY_PREVIOUS, so it can be removed."
	default:
		line += "."
	}
	return line, warnings, nil
}
