// Authenticator setup: setup codes, the secret waiting to be confirmed, and
// the first-administrator code once it is spent.

package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// totpSetupSchema adds the setup tables. It is not part of the baseline:
// every statement is IF NOT EXISTS and runs at every open, so a database at
// schema version 1 gains the tables without a new version, and a release from
// before them, started on the same database, ignores them (checkBaseline
// leaves extra tables alone). Rolling back by pin therefore still works.
const totpSetupSchema = `
CREATE TABLE IF NOT EXISTS totp_setup_codes (
	email      TEXT PRIMARY KEY,
	code_hash  TEXT NOT NULL,
	created_by TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS totp_pending (
	session_id INTEGER PRIMARY KEY,
	email      TEXT NOT NULL,
	secret     TEXT NOT NULL,
	source     TEXT NOT NULL,
	code_hash  TEXT NOT NULL DEFAULT '',
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS totp_setup_spent (
	code_hash TEXT PRIMARY KEY,
	email     TEXT NOT NULL,
	spent_at  INTEGER NOT NULL
);
`

// Where a pending secret came from.
const (
	// TOTPSourceCode: a setup code another administrator created.
	TOTPSourceCode = "code"
	// TOTPSourceFirst: the first-administrator code (TOTP_SETUP_CODE).
	TOTPSourceFirst = "first"
	// TOTPSourceReplace: an administrator holding the admin tier replacing,
	// or setting up, their own authenticator.
	TOTPSourceReplace = "replace"
)

var (
	// ErrTOTPPendingGone: the pending secret has expired, been replaced or
	// been confirmed already.
	ErrTOTPPendingGone = errors.New("the pending authenticator is gone")
	// ErrTOTPSetupCodeGone: the setup code behind a pending secret has been
	// used, replaced or has expired, or the first-administrator code is spent.
	ErrTOTPSetupCodeGone = errors.New("the setup code is gone")
	// ErrTOTPSecretExists: a setup code or the first-administrator code may
	// only set up a first authenticator, and one exists.
	ErrTOTPSecretExists = errors.New("an authenticator is already set up")
)

// TOTPSetupCode is a one-time setup code for an administrator. Only its hash
// is stored.
type TOTPSetupCode struct {
	Email     string
	CodeHash  string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// TOTPPending is a new authenticator secret waiting for its first code. It
// belongs to one session; Secret is sealed by the caller.
type TOTPPending struct {
	SessionID int64
	Email     string
	Secret    string
	Source    string
	CodeHash  string
	ExpiresAt time.Time
	// UsedStep is the time step of the code that confirmed the secret,
	// saved with it by ConfirmTOTPPending as its last accepted step, so that
	// code cannot pass the admin step again. It is not part of the pending
	// row.
	UsedStep int64
}

// SaveTOTPSetupCode stores a setup code, replacing any earlier code for the
// same address, and deletes expired codes.
func (s *SQLite) SaveTOTPSetupCode(ctx context.Context, c TOTPSetupCode) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM totp_setup_codes WHERE expires_at <= ?`, c.CreatedAt.Unix()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO totp_setup_codes (email, code_hash, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?)
ON CONFLICT(email) DO UPDATE SET code_hash = excluded.code_hash, created_by = excluded.created_by,
	created_at = excluded.created_at, expires_at = excluded.expires_at`,
		c.Email, c.CodeHash, c.CreatedBy, c.CreatedAt.Unix(), c.ExpiresAt.Unix())
	return err
}

// GetTOTPSetupCode returns the setup code for an address, expired or not.
func (s *SQLite) GetTOTPSetupCode(ctx context.Context, email string) (TOTPSetupCode, bool, error) {
	var c TOTPSetupCode
	var created, expires int64
	err := s.db.QueryRowContext(ctx, `SELECT email, code_hash, created_by, created_at, expires_at FROM totp_setup_codes WHERE email = ?`, email).
		Scan(&c.Email, &c.CodeHash, &c.CreatedBy, &created, &expires)
	if err == sql.ErrNoRows {
		return TOTPSetupCode{}, false, nil
	}
	if err != nil {
		return TOTPSetupCode{}, false, err
	}
	c.CreatedAt, c.ExpiresAt = time.Unix(created, 0), time.Unix(expires, 0)
	return c, true, nil
}

// SaveTOTPPending stores a session's pending secret, replacing any earlier
// one for the session, and deletes expired ones.
func (s *SQLite) SaveTOTPPending(ctx context.Context, p TOTPPending, now time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM totp_pending WHERE expires_at <= ?`, now.Unix()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO totp_pending (session_id, email, secret, source, code_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(session_id) DO UPDATE SET email = excluded.email, secret = excluded.secret, source = excluded.source,
	code_hash = excluded.code_hash, expires_at = excluded.expires_at`,
		p.SessionID, p.Email, p.Secret, p.Source, p.CodeHash, p.ExpiresAt.Unix())
	return err
}

// GetTOTPPending returns a session's pending secret, expired or not.
func (s *SQLite) GetTOTPPending(ctx context.Context, sessionID int64) (TOTPPending, bool, error) {
	var p TOTPPending
	var expires int64
	err := s.db.QueryRowContext(ctx, `SELECT session_id, email, secret, source, code_hash, expires_at FROM totp_pending WHERE session_id = ?`, sessionID).
		Scan(&p.SessionID, &p.Email, &p.Secret, &p.Source, &p.CodeHash, &expires)
	if err == sql.ErrNoRows {
		return TOTPPending{}, false, nil
	}
	if err != nil {
		return TOTPPending{}, false, err
	}
	p.ExpiresAt = time.Unix(expires, 0)
	return p, true, nil
}

// DeleteTOTPPending deletes a session's pending secret, if any.
func (s *SQLite) DeleteTOTPPending(ctx context.Context, sessionID int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM totp_pending WHERE session_id = ?`, sessionID)
	return err
}

// TOTPSetupSpent reports whether a first-administrator code, by its hash, has
// been spent.
func (s *SQLite) TOTPSetupSpent(ctx context.Context, codeHash string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM totp_setup_spent WHERE code_hash = ?`, codeHash).Scan(&n)
	return n > 0, err
}

// SpendTOTPSetupCode records a first-administrator code, by its hash, as
// spent, if it is not already.
func (s *SQLite) SpendTOTPSetupCode(ctx context.Context, codeHash, email string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO totp_setup_spent (code_hash, email, spent_at) VALUES (?, ?, ?) ON CONFLICT(code_hash) DO NOTHING`,
		codeHash, email, now.Unix())
	return err
}

// AnyTOTPSecret reports whether any of the addresses has an authenticator
// secret.
func (s *SQLite) AnyTOTPSecret(ctx context.Context, emails []string) (bool, error) {
	return anyTOTPSecret(ctx, s.db, emails)
}

type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func anyTOTPSecret(ctx context.Context, q queryer, emails []string) (bool, error) {
	if len(emails) == 0 {
		return false, nil
	}
	args := make([]any, len(emails))
	for i, e := range emails {
		args[i] = e
	}
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM totp_secrets WHERE email IN (?`+strings.Repeat(", ?", len(emails)-1)+`)`, args...).Scan(&n)
	return n > 0, err
}

// ConfirmTOTPPending saves a confirmed pending secret as the address's
// authenticator, in one transaction with everything that makes it valid:
//
//   - the pending row is deleted, and must still be there, unexpired, for
//     this session and address, holding this secret (else ErrTOTPPendingGone);
//   - for a setup code, the code is deleted, and must still be there,
//     unexpired, with the hash the pending row recorded (else
//     ErrTOTPSetupCodeGone), and the address must have no authenticator (else
//     ErrTOTPSecretExists);
//   - for the first-administrator code, its hash is recorded as spent, and
//     must not have been already (else ErrTOTPSetupCodeGone), and none of
//     admins may have an authenticator (else ErrTOTPSecretExists);
//   - for a replacement, the secret replaces the address's current one.
//
// Two confirmations racing for one pending row, one setup code or the
// first-administrator code therefore save at most one secret.
func (s *SQLite) ConfirmTOTPPending(ctx context.Context, p TOTPPending, admins []string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	res, err := tx.ExecContext(ctx, `DELETE FROM totp_pending WHERE session_id = ? AND email = ? AND secret = ? AND source = ? AND code_hash = ? AND expires_at > ?`,
		p.SessionID, p.Email, p.Secret, p.Source, p.CodeHash, now.Unix())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrTOTPPendingGone
	}
	switch p.Source {
	case TOTPSourceCode:
		res, err := tx.ExecContext(ctx, `DELETE FROM totp_setup_codes WHERE email = ? AND code_hash = ? AND expires_at > ?`, p.Email, p.CodeHash, now.Unix())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrTOTPSetupCodeGone
		}
		if has, err := anyTOTPSecret(ctx, tx, []string{p.Email}); err != nil {
			return err
		} else if has {
			return ErrTOTPSecretExists
		}
	case TOTPSourceFirst:
		res, err := tx.ExecContext(ctx, `INSERT INTO totp_setup_spent (code_hash, email, spent_at) VALUES (?, ?, ?) ON CONFLICT(code_hash) DO NOTHING`,
			p.CodeHash, p.Email, now.Unix())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrTOTPSetupCodeGone
		}
		if has, err := anyTOTPSecret(ctx, tx, append([]string{p.Email}, admins...)); err != nil {
			return err
		} else if has {
			return ErrTOTPSecretExists
		}
	case TOTPSourceReplace:
	default:
		return ErrTOTPPendingGone
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO totp_secrets (email, secret, last_step) VALUES (?, ?, ?)
ON CONFLICT(email) DO UPDATE SET secret = excluded.secret, last_step = excluded.last_step`, p.Email, p.Secret, p.UsedStep); err != nil {
		return err
	}
	return tx.Commit()
}
