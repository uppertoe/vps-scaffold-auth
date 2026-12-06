package server

import (
	"context"
	"fmt"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// resealDerived seals again, with DATA_ENCRYPTION_KEY, every stored secret
// that opens only with the key derived from SESSION_SECRET: one sealed by
// this gateway before the setting was given. A sealed value records no key,
// and the gateway opens with one key only, so such a secret would otherwise
// never open again. It runs once per database, before anything is served,
// in one transaction that also records that it has run; every later start
// skips it, so a derived-key value written into the database afterwards
// (by someone who also knows SESSION_SECRET) is never turned into a live
// secret. It logs counts only, never a value or a key.
//
// A value that opens with neither key is left as it is and counted in an
// error line: it stays unreadable, and is refused where it is used (an
// administrator's step, a card's sheet), as before. Refusing to start over
// it would also shut out every break-glass card. rotateSealed, which runs
// next, stops the start only when its key check opens with neither key
// (G77). During a rotation of DATA_ENCRYPTION_KEY, configured also opens
// with the previous key, so a value sealed with that is left for
// rotateSealed.
func resealDerived(ctx context.Context, st store.Store, sessionSecret []byte, configured *secretbox.Keyring, logf func(string, ...any)) error {
	derived, err := secretbox.New(secretbox.DeriveKey(sessionSecret))
	if err != nil {
		return err
	}
	resealed := 0
	unreadable := map[string]int{}
	ran, err := st.ResealSecrets(ctx, time.Now(), func(column, value string) (string, bool, error) {
		if _, err := configured.Open(value); err == nil {
			return value, false, nil
		}
		plain, err := derived.Open(value)
		if err != nil {
			unreadable[column]++
			return value, false, nil
		}
		sealed, err := configured.Seal(plain)
		if err != nil {
			return "", false, fmt.Errorf("sealing a stored secret again: %w", err)
		}
		resealed++
		return sealed, true, nil
	})
	if err != nil {
		return fmt.Errorf("stored secrets: %w", err)
	}
	if !ran {
		return nil
	}
	if resealed > 0 {
		logf("secrets: %d stored secrets were sealed with the key derived from SESSION_SECRET and have been sealed again with DATA_ENCRYPTION_KEY", resealed)
	}
	for _, col := range store.SealedColumns {
		if n := unreadable[col]; n > 0 {
			logf("ERROR secrets: %d values in %s open with neither DATA_ENCRYPTION_KEY nor the key derived from SESSION_SECRET; they were left as they are", n, col)
		}
	}
	return nil
}
