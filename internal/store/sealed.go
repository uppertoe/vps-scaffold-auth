package store

import (
	"context"
	"fmt"
	"time"
)

// resealSchema is a table added after the baseline, made at every open like
// totpSetupSchema; a release from before it ignores it. Its one row records
// that the re-seal (ResealSecrets) has run to completion on this database.
const resealSchema = `
CREATE TABLE IF NOT EXISTS secret_reseals (
	name    TEXT PRIMARY KEY,
	done_at INTEGER NOT NULL
);`

// resealDerivedName names the re-seal of values sealed with the key derived
// from SESSION_SECRET.
const resealDerivedName = "derived-key"

// SealedColumns are the columns whose values the gateway seals with its
// at-rest key (internal/secretbox): administrators' authenticator secrets,
// secrets waiting to be confirmed, and break-glass card tokens.
var SealedColumns = []string{"totp_secrets.secret", "totp_pending.secret", "break_glass_codes.token_enc"}

var sealedColumnSQL = map[string][2]string{
	"totp_secrets.secret":         {"totp_secrets", "secret"},
	"totp_pending.secret":         {"totp_pending", "secret"},
	"break_glass_codes.token_enc": {"break_glass_codes", "token_enc"},
}

// ResealSecrets passes each non-empty sealed value to reseal and writes back
// those it changes, then records that the re-seal is done, in one
// transaction. Once that record exists it does nothing and reports ran
// false, so a value written later is never sealed again.
func (s *SQLite) ResealSecrets(ctx context.Context, now time.Time, reseal func(column, value string) (string, bool, error)) (ran bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var done int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_reseals WHERE name = ?`, resealDerivedName).Scan(&done); err != nil {
		return false, err
	}
	if done > 0 {
		return false, nil
	}
	for _, col := range SealedColumns {
		tc := sealedColumnSQL[col]
		type row struct {
			id    int64
			value string
		}
		var rows []row
		q, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT rowid, %s FROM %s WHERE %s <> ''`, tc[1], tc[0], tc[1]))
		if err != nil {
			return false, err
		}
		for q.Next() {
			var r row
			if err := q.Scan(&r.id, &r.value); err != nil {
				q.Close()
				return false, err
			}
			rows = append(rows, r)
		}
		if err := q.Close(); err != nil {
			return false, err
		}
		for _, r := range rows {
			v, changed, err := reseal(col, r.value)
			if err != nil {
				return false, err
			}
			if !changed {
				continue
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET %s = ? WHERE rowid = ?`, tc[0], tc[1]), v, r.id); err != nil {
				return false, err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO secret_reseals (name, done_at) VALUES (?, ?)`, resealDerivedName, now.Unix()); err != nil {
		return false, err
	}
	return true, tx.Commit()
}
