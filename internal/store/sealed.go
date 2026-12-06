package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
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

// sealedColumnSQL names each sealed column's table and column, and the
// condition a row must meet to be live: a pending secret that has not
// expired, a card that has not been withdrawn. A row that is not live is
// never opened again, so the re-seals and the start-up check pass over it.
// A "?" in live is the time now, in Unix seconds. Every name and condition
// here is a constant, never input.
var sealedColumnSQL = map[string]struct{ table, column, live string }{
	"totp_secrets.secret":         {"totp_secrets", "secret", ""},
	"totp_pending.secret":         {"totp_pending", "secret", "expires_at > ?"},
	"break_glass_codes.token_enc": {"break_glass_codes", "token_enc", "status = '" + BreakGlassActive + "'"},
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
	if err := resealColumns(ctx, tx, now, reseal); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO secret_reseals (name, done_at) VALUES (?, ?)`, resealDerivedName, now.Unix()); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// SealedValue is one stored sealed value and the column it is kept in.
type SealedValue struct {
	Column string // as in SealedColumns
	Value  string
}

// sealedRow is a sealed value with its row.
type sealedRow struct {
	column string
	id     int64
	value  string
}

// rowsQuerier is what readSealed needs of a *sql.DB or a *sql.Tx.
type rowsQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// readSealed reads every non-empty sealed value in a live row (see
// sealedColumnSQL), column by column in the order of SealedColumns.
func readSealed(ctx context.Context, q rowsQuerier, now time.Time) ([]sealedRow, error) {
	var out []sealedRow
	for _, col := range SealedColumns {
		tc := sealedColumnSQL[col]
		query := fmt.Sprintf(`SELECT rowid, %s FROM %s WHERE %s <> ''`, tc.column, tc.table, tc.column)
		var args []any
		if tc.live != "" {
			query += " AND " + tc.live
			if strings.Contains(tc.live, "?") {
				args = append(args, now.Unix())
			}
		}
		rows, err := q.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			r := sealedRow{column: col}
			if err := rows.Scan(&r.id, &r.value); err != nil {
				rows.Close()
				return nil, err
			}
			out = append(out, r)
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// resealColumns passes each sealed value readSealed reads to reseal and
// writes back, within tx, those it changes. An error from reseal stops it.
func resealColumns(ctx context.Context, tx *sql.Tx, now time.Time, reseal func(column, value string) (string, bool, error)) error {
	rows, err := readSealed(ctx, tx, now)
	if err != nil {
		return err
	}
	for _, r := range rows {
		v, changed, err := reseal(r.column, r.value)
		if err != nil {
			return err
		}
		if !changed {
			continue
		}
		tc := sealedColumnSQL[r.column]
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET %s = ? WHERE rowid = ?`, tc.table, tc.column), v, r.id); err != nil {
			return err
		}
	}
	return nil
}

// SealedValues returns every non-empty sealed value in a live row.
func (s *SQLite) SealedValues(ctx context.Context, now time.Time) ([]SealedValue, error) {
	rows, err := readSealed(ctx, s.db, now)
	if err != nil {
		return nil, err
	}
	out := make([]SealedValue, len(rows))
	for i, r := range rows {
		out[i] = SealedValue{Column: r.column, Value: r.value}
	}
	return out, nil
}

// RotateSealed passes each sealed value in a live row to reseal and writes back
// those it changes, in one transaction: an error from reseal, or a failure
// part-way, writes nothing, so the next start finds every value as it was
// and does it all again. Unlike ResealSecrets it records nothing, and runs
// whenever it is called.
func (s *SQLite) RotateSealed(ctx context.Context, now time.Time, reseal func(column, value string) (string, bool, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if err := resealColumns(ctx, tx, now, reseal); err != nil {
		return err
	}
	return tx.Commit()
}

// ReadSealedFile reads, read-only, every sealed value in the database at
// path, for -check-config, and whether the re-seal of the derived key's
// values (ResealSecrets) has run on it. Like CheckSchema it never writes,
// and returns an fs.ErrNotExist error when there is no file.
func ReadSealedFile(path string, now time.Time) (values []SealedValue, derivedResealed bool, err error) {
	db, err := openReadOnly(path)
	if err != nil {
		return nil, false, err
	}
	defer db.Close()
	ctx := context.Background()
	var tables int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'secret_reseals'`).Scan(&tables); err != nil {
		return nil, false, err
	}
	if tables > 0 {
		var done int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM secret_reseals WHERE name = ?`, resealDerivedName).Scan(&done); err != nil {
			return nil, false, err
		}
		derivedResealed = done > 0
	}
	values, err = (&SQLite{db: db}).SealedValues(ctx, now)
	return values, derivedResealed, err
}

// openReadOnly opens the database at path read-only, as CheckSchema does.
func openReadOnly(path string) (*sql.DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	mode := "mode=ro"
	if _, err := os.Stat(path + "-wal"); errors.Is(err, fs.ErrNotExist) {
		mode += "&immutable=1"
	}
	db, err := sql.Open("sqlite", fmt.Sprintf("file:%s?%s&_pragma=busy_timeout(5000)", path, mode))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}
