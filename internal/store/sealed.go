package store

import (
	"context"
	"fmt"
)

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
// those it changes, in one transaction.
func (s *SQLite) ResealSecrets(ctx context.Context, reseal func(column, value string) (string, bool, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	for _, col := range SealedColumns {
		tc := sealedColumnSQL[col]
		type row struct {
			id    int64
			value string
		}
		var rows []row
		q, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT rowid, %s FROM %s WHERE %s <> ''`, tc[1], tc[0], tc[1]))
		if err != nil {
			return err
		}
		for q.Next() {
			var r row
			if err := q.Scan(&r.id, &r.value); err != nil {
				q.Close()
				return err
			}
			rows = append(rows, r)
		}
		if err := q.Close(); err != nil {
			return err
		}
		for _, r := range rows {
			v, changed, err := reseal(col, r.value)
			if err != nil {
				return err
			}
			if !changed {
				continue
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET %s = ? WHERE rowid = ?`, tc[0], tc[1]), v, r.id); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}
