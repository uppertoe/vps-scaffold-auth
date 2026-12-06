package server

import (
	"context"
	"fmt"
	"strings"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// rotateSealed checks, at every start and before anything is served, that
// every stored secret opens with the at-rest keys, and completes a rotation
// of DATA_ENCRYPTION_KEY (ASVS V11.2.2).
//
// A value that opens only with DATA_ENCRYPTION_KEY_PREVIOUS is sealed again
// with DATA_ENCRYPTION_KEY, every such value in one transaction, so a start
// that stops part-way leaves every value as it was and the next start does
// it all again. Once that has committed, the keyring drops the previous key,
// and from then on a value sealed with it is refused.
//
// A value that opens with neither key stops the start, before anything is
// written: the error names each table and column with a count, never a value
// or a key. A wrong DATA_ENCRYPTION_KEY, or a wrong previous key during a
// rotation, is therefore never accepted quietly; -check-config makes the same
// check (CheckSealed) before a deploy recreates the gateway.
//
// It logs counts only.
func rotateSealed(ctx context.Context, st store.Store, keys *secretbox.Keyring, logf func(string, ...any)) error {
	values, err := st.SealedValues(ctx)
	if err != nil {
		return fmt.Errorf("stored secrets: %w", err)
	}
	state := classifySealed(values, keys, nil)
	if err := state.unreadableError(keys.Rotating()); err != nil {
		return err
	}
	if !keys.Rotating() {
		return nil
	}
	if state.previous == 0 {
		logf("secrets: every stored secret opens with DATA_ENCRYPTION_KEY, so DATA_ENCRYPTION_KEY_PREVIOUS is not needed; remove it at the next deploy")
		keys.Retire()
		return nil
	}
	resealed := 0
	err = st.RotateSealed(ctx, func(column, value string) (string, bool, error) {
		plain, which, err := keys.OpenWhich(value)
		if err != nil {
			// Written since the check above, which nothing should do
			// before the gateway serves; refuse rather than guess.
			return "", false, fmt.Errorf("a value in %s opens with neither DATA_ENCRYPTION_KEY nor DATA_ENCRYPTION_KEY_PREVIOUS", column)
		}
		if which == secretbox.Current {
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
	logf("secrets: %d stored secrets (%s) were sealed with DATA_ENCRYPTION_KEY_PREVIOUS and have been sealed again with DATA_ENCRYPTION_KEY; every stored secret now opens with DATA_ENCRYPTION_KEY, so remove DATA_ENCRYPTION_KEY_PREVIOUS at the next deploy",
		resealed, state.previousByColumn())
	return nil
}

// sealedState counts stored secrets by the key they open with.
type sealedState struct {
	current, previous, derived int
	previousIn                 map[string]int // column: values opening only with the previous key
	unreadable                 map[string]int // column: values opening with no key
}

// classifySealed sorts values by the key they open with: the current key,
// the previous key, derived (when not nil; for -check-config before the
// derived key's re-seal has run), or none.
func classifySealed(values []store.SealedValue, keys *secretbox.Keyring, derived *secretbox.Box) sealedState {
	s := sealedState{previousIn: map[string]int{}, unreadable: map[string]int{}}
	for _, v := range values {
		_, which, err := keys.OpenWhich(v.Value)
		switch {
		case err == nil && which == secretbox.Current:
			s.current++
		case err == nil:
			s.previous++
			s.previousIn[v.Column]++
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

// unreadableError is the refusal for values that open with no key, naming
// each table and column with a count, or nil when there are none.
func (s sealedState) unreadableError(rotating bool) error {
	if len(s.unreadable) == 0 {
		return nil
	}
	var parts []string
	for _, col := range store.SealedColumns {
		if n := s.unreadable[col]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d in %s", n, col))
		}
	}
	opens := "do not open with DATA_ENCRYPTION_KEY"
	if rotating {
		opens = "open with neither DATA_ENCRYPTION_KEY nor DATA_ENCRYPTION_KEY_PREVIOUS"
	}
	return fmt.Errorf("stored secrets: values (%s) %s, so the gateway does not start: check that DATA_ENCRYPTION_KEY is the key these secrets were sealed with and, during a rotation, that DATA_ENCRYPTION_KEY_PREVIOUS is the key being replaced",
		strings.Join(parts, ", "), opens)
}

// previousByColumn lists the columns holding values that open only with
// the previous key, with their counts.
func (s sealedState) previousByColumn() string {
	var parts []string
	for _, col := range store.SealedColumns {
		if n := s.previousIn[col]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d in %s", n, col))
		}
	}
	return strings.Join(parts, ", ")
}

// CheckSealed is -check-config's view of the stored secrets: it reads the
// database at cfg.SQLitePath read-only, never writing it, and returns a line
// on the state of the at-rest keys, or the error a start would stop with.
// The error satisfies errors.Is(err, fs.ErrNotExist) when there is no
// database.
func CheckSealed(cfg *config.Config) (string, error) {
	values, derivedDone, err := store.ReadSealedFile(cfg.SQLitePath)
	if err != nil {
		return "", err
	}
	keys, err := secretbox.NewKeyring(cfg.DataEncryptionKey, cfg.DataEncryptionKeyPrevious)
	if err != nil {
		return "", err
	}
	var derived *secretbox.Box
	if !derivedDone {
		// Transitional, with resealDerived: a database a release from
		// before DATA_ENCRYPTION_KEY last ran, whose values the next start
		// seals again.
		if derived, err = secretbox.New(secretbox.DeriveKey(cfg.SessionSecret)); err != nil {
			return "", err
		}
	}
	state := classifySealed(values, keys, derived)
	if err := state.unreadableError(keys.Rotating()); err != nil {
		return "", err
	}
	line := fmt.Sprintf("%d stored secrets open with DATA_ENCRYPTION_KEY", state.current)
	if state.derived > 0 {
		line += fmt.Sprintf(", and %d with the key derived from SESSION_SECRET, which the next start seals again with DATA_ENCRYPTION_KEY", state.derived)
	}
	switch {
	case keys.Rotating() && state.previous > 0:
		line += fmt.Sprintf(". %d (%s) open only with DATA_ENCRYPTION_KEY_PREVIOUS, and the next start seals them again with DATA_ENCRYPTION_KEY.", state.previous, state.previousByColumn())
	case keys.Rotating():
		line += ". No stored secret needs DATA_ENCRYPTION_KEY_PREVIOUS, so it can be removed."
	default:
		line += "."
	}
	return line, nil
}
