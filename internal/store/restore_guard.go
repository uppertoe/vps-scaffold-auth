package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// restoreGuardSchema holds the database's half of the restore guard
// (internal/restoreguard): one row, the lineage and generation the gateway
// last wrote, which the guard compares with the copy it keeps outside the
// backups. Like totpSetupSchema it is made at every open, so an earlier
// release started on the same database ignores it.
const restoreGuardSchema = `
CREATE TABLE IF NOT EXISTS restore_guard (
	id          INTEGER PRIMARY KEY CHECK (id = 1),
	lineage     TEXT NOT NULL,
	generation  INTEGER NOT NULL,
	at          INTEGER NOT NULL,
	marked      INTEGER NOT NULL DEFAULT 0,
	restored_at INTEGER NOT NULL DEFAULT 0,
	incomplete_since INTEGER NOT NULL DEFAULT 0,
	incomplete_gen   INTEGER NOT NULL DEFAULT 0
);
`

// RestoreGuardRow is the restore guard's row.
type RestoreGuardRow struct {
	Lineage string
	Gen     int64
	// At is when Gen was written. In a restored database it is within a
	// minute of when the backup was taken.
	At time.Time
	// Marked is set by -after-restore: the next start treats the database
	// as restored.
	Marked bool
	// RestoredAt is when the gateway last handled a restore.
	RestoredAt time.Time
	// IncompleteSince is when a removal was first made that the ledger
	// could not record, and IncompleteGen the generation of the latest; a
	// restore of a database at or before that generation has a partial
	// record. Zero: none.
	IncompleteSince time.Time
	IncompleteGen   int64
}

func readRestoreGuard(ctx context.Context, db *sql.DB) (RestoreGuardRow, bool, error) {
	var r RestoreGuardRow
	var at, restored, inc int64
	var marked int
	err := db.QueryRowContext(ctx, `SELECT lineage, generation, at, marked, restored_at, incomplete_since, incomplete_gen FROM restore_guard WHERE id = 1`).
		Scan(&r.Lineage, &r.Gen, &at, &marked, &restored, &inc, &r.IncompleteGen)
	if errors.Is(err, sql.ErrNoRows) {
		return RestoreGuardRow{}, false, nil
	}
	if err != nil {
		return RestoreGuardRow{}, false, err
	}
	r.At, r.Marked, r.RestoredAt, r.IncompleteSince = timeOrZero(at), marked != 0, timeOrZero(restored), timeOrZero(inc)
	return r, true, nil
}

// RestoreGuard returns the restore guard's row, if there is one.
func (s *SQLite) RestoreGuard(ctx context.Context) (RestoreGuardRow, bool, error) {
	return readRestoreGuard(ctx, s.db)
}

// SwapRestoreGuard writes next only if the row is still old (nil: there is
// no row), and reports whether it did. A database replaced since old was read
// therefore keeps its row, for the guard to find.
func (s *SQLite) SwapRestoreGuard(ctx context.Context, old *RestoreGuardRow, next RestoreGuardRow) (bool, error) {
	marked := 0
	if next.Marked {
		marked = 1
	}
	var res sql.Result
	var err error
	if old == nil {
		res, err = s.db.ExecContext(ctx,
			`INSERT INTO restore_guard (id, lineage, generation, at, marked, restored_at) VALUES (1, ?, ?, ?, ?, ?)
			 ON CONFLICT(id) DO NOTHING`,
			next.Lineage, next.Gen, unixOrZero(next.At), marked, unixOrZero(next.RestoredAt))
	} else {
		was := 0
		if old.Marked {
			was = 1
		}
		res, err = s.db.ExecContext(ctx,
			`UPDATE restore_guard SET lineage = ?, generation = ?, at = ?, marked = ?, restored_at = ?
			 WHERE id = 1 AND lineage = ? AND generation = ? AND marked = ?`,
			next.Lineage, next.Gen, unixOrZero(next.At), marked, unixOrZero(next.RestoredAt),
			old.Lineage, old.Gen, was)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// MarkRestored marks the database as restored, for -after-restore: the next
// start, or the running gateway's next check, treats it as restored.
func (s *SQLite) MarkRestored(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO restore_guard (id, lineage, generation, at, marked) VALUES (1, '', 0, 0, 1)
		 ON CONFLICT(id) DO UPDATE SET marked = 1`)
	return err
}

// MarkIncomplete records that a removal was made at gen that the ledger
// could not record: the first time is kept, and the latest generation.
func (s *SQLite) MarkIncomplete(ctx context.Context, at time.Time, gen int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO restore_guard (id, lineage, generation, at, incomplete_since, incomplete_gen) VALUES (1, '', 0, 0, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   incomplete_since = CASE WHEN incomplete_since = 0 THEN excluded.incomplete_since ELSE incomplete_since END,
		   incomplete_gen = MAX(incomplete_gen, excluded.incomplete_gen)`, at.Unix(), gen)
	return err
}

// Created reports whether this open made the database: it had no tables.
func (s *SQLite) Created() bool { return s.created }

// Voided counts what VoidOutstanding made unusable.
type Voided struct {
	Codes       int // emailed sign-in codes
	SetupCodes  int // authenticator setup codes and setups under way
	Invitations int // open invitations withdrawn
}

// VoidOutstanding makes every outstanding one-time thing the database holds
// unusable, in one transaction: it deletes every emailed code and its
// attempt counts, every authenticator setup code and setup under way, and
// withdraws every open invitation. It is the restore guard's response to a
// restore, which may have revived any of them after use.
func (s *SQLite) VoidOutstanding(ctx context.Context, now time.Time) (Voided, error) {
	var v Voided
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return v, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	count := func(q string, args ...any) (int, error) {
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			return 0, err
		}
		n, err := res.RowsAffected()
		return int(n), err
	}
	if v.Codes, err = count(`DELETE FROM codes`); err != nil {
		return v, err
	}
	if _, err = count(`DELETE FROM code_attempts`); err != nil {
		return v, err
	}
	a, err := count(`DELETE FROM totp_setup_codes`)
	if err != nil {
		return v, err
	}
	b, err := count(`DELETE FROM totp_pending`)
	if err != nil {
		return v, err
	}
	v.SetupCodes = a + b
	if v.Invitations, err = count(`UPDATE invitations SET withdrawn_at = ? WHERE accepted_at = 0 AND withdrawn_at = 0`, now.Unix()); err != nil {
		return v, err
	}
	return v, tx.Commit()
}

// RevocationCheck is what CheckRevocations found.
type RevocationCheck struct {
	Row    RestoreGuardRow
	HasRow bool
	// PasskeysPresent counts the credential IDs asked about that the
	// database still holds; CardsActive the card token hashes that are
	// still active.
	PasskeysPresent int
	CardsActive     int
}

// CheckRevocations opens the database at path read-only, as CheckSchema
// does, and reads the restore guard's row and whether each of the removed
// passkeys (by credential ID) and withdrawn or replaced card tokens (by
// hash) is still there. It never writes the database. A database from
// before the restore guard has no row.
func CheckRevocations(path string, credentialIDs [][]byte, cardHashes []string) (RevocationCheck, error) {
	var out RevocationCheck
	db, err := openReadOnly(path)
	if err != nil {
		return out, err
	}
	defer db.Close()
	ctx := context.Background()
	out.Row, out.HasRow, err = readRestoreGuard(ctx, db)
	if err != nil && !strings.Contains(err.Error(), "no such table") {
		return out, err
	}
	for _, id := range credentialIDs {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE credential_id = ?`, id).Scan(&n); err != nil {
			return out, err
		}
		if n > 0 {
			out.PasskeysPresent++
		}
	}
	for _, h := range cardHashes {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM break_glass_codes WHERE token_hash = ? AND status = ?`, h, BreakGlassActive).Scan(&n); err != nil {
			return out, err
		}
		if n > 0 {
			out.CardsActive++
		}
	}
	return out, nil
}
