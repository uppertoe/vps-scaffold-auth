//go:build demo

// The demonstration's workspaces and personas. Only a demonstration build
// compiles this file, and only a demonstration database has these tables.

package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const demoPersonaSchema = `
CREATE TABLE IF NOT EXISTS demo_workspaces (
	id         TEXT PRIMARY KEY,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	revoked_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS demo_personas (
	uid       TEXT PRIMARY KEY,
	workspace TEXT NOT NULL REFERENCES demo_workspaces(id),
	key       TEXT NOT NULL,
	name      TEXT NOT NULL,
	address   TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_demo_personas_workspace ON demo_personas(workspace);
-- Every address ever retired, so that none is issued again. A tombstone
-- holds only the address and the time.
CREATE TABLE IF NOT EXISTS demo_tombstones (
	address    TEXT PRIMARY KEY,
	retired_at INTEGER NOT NULL
);
-- A handoff the Front desk gives a browser to start one persona's sign-in:
-- single use, short-lived, and stored only as the SHA-256 of its token.
CREATE TABLE IF NOT EXISTS demo_handoffs (
	hash        BLOB PRIMARY KEY,
	workspace   TEXT NOT NULL,
	uid         TEXT NOT NULL,
	rd          TEXT NOT NULL,
	expires_at  INTEGER NOT NULL,
	-- Set when the handoff is used: the nonce the sign-in state carries,
	-- and when. A used handoff is never used again.
	nonce       TEXT NOT NULL DEFAULT '',
	consumed_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_demo_handoffs_workspace ON demo_handoffs(workspace);`

// demoTables makes the demonstration's tables in the schema's transaction.
func demoTables(tx *sql.Tx) error {
	_, err := tx.Exec(demoPersonaSchema)
	return err
}

// DemoPersona is one persona of a workspace.
type DemoPersona struct {
	UID     string
	Key     string
	Name    string
	Address string
}

// DemoWorkspace is a visit's workspace and its personas.
type DemoWorkspace struct {
	ID       string
	Created  time.Time
	Expires  time.Time
	Revoked  time.Time // zero while live
	Personas []DemoPersona
}

var (
	// ErrAddressTaken is CreateDemoWorkspace's refusal of an address that
	// a live persona holds or a retired one held; the caller draws again.
	ErrAddressTaken = errors.New("a persona's address has been issued before")
	// ErrWorkspacesFull is its refusal when the live workspaces are at the
	// limit.
	ErrWorkspacesFull = errors.New("the demonstration holds as many live workspaces as it may")
)

// CreateDemoWorkspace stores a workspace, its personas and their role
// grants, all or nothing, in one transaction: refused with ErrWorkspacesFull
// when max workspaces are live, and with ErrAddressTaken when any address
// is held by a persona or a tombstone. Each grant is a person assignment
// ending at the workspace's expiry.
func (s *SQLite) CreateDemoWorkspace(ctx context.Context, w DemoWorkspace, grants []RoleAssignment, max int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM demo_workspaces WHERE revoked_at = 0`).Scan(&live); err != nil {
		return err
	}
	if live >= max {
		return ErrWorkspacesFull
	}
	for _, p := range w.Personas {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM demo_tombstones WHERE address = ?) + (SELECT COUNT(*) FROM demo_personas WHERE address = ?)`, p.Address, p.Address).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrAddressTaken
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO demo_workspaces (id, created_at, expires_at) VALUES (?, ?, ?)`,
		w.ID, w.Created.Unix(), w.Expires.Unix()); err != nil {
		return err
	}
	for _, p := range w.Personas {
		if _, err := tx.ExecContext(ctx, `INSERT INTO demo_personas (uid, workspace, key, name, address) VALUES (?, ?, ?, ?, ?)`,
			p.UID, w.ID, p.Key, p.Name, p.Address); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return ErrAddressTaken
			}
			return err
		}
	}
	for _, g := range grants {
		if g.Kind != AssignPerson || g.Until.IsZero() {
			return errors.New("a persona's grant must be a person assignment with an end")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO role_assignments (app, role, kind, ref, until, how, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			g.App, g.Role, g.Kind, g.Ref, g.Until.Unix(), g.How, "demo", w.Created.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DemoWorkspaceByID returns a workspace and its live personas; ok is false
// for one that was never made.
func (s *SQLite) DemoWorkspaceByID(ctx context.Context, id string) (DemoWorkspace, bool, error) {
	w := DemoWorkspace{ID: id}
	var created, expires, revoked int64
	err := s.db.QueryRowContext(ctx, `SELECT created_at, expires_at, revoked_at FROM demo_workspaces WHERE id = ?`, id).Scan(&created, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return w, false, nil
	}
	if err != nil {
		return w, false, err
	}
	w.Created, w.Expires = time.Unix(created, 0), time.Unix(expires, 0)
	if revoked != 0 {
		w.Revoked = time.Unix(revoked, 0)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT uid, key, name, address FROM demo_personas WHERE workspace = ? ORDER BY rowid`, id)
	if err != nil {
		return w, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var p DemoPersona
		if err := rows.Scan(&p.UID, &p.Key, &p.Name, &p.Address); err != nil {
			return w, false, err
		}
		w.Personas = append(w.Personas, p)
	}
	return w, true, rows.Err()
}

// RetireDemoWorkspace retires a workspace's personas, in one transaction:
// their codes, wrong-code counts and role assignments are deleted, their
// rows are deleted, a tombstone is kept for each address, and the
// workspace's handoffs are deleted. It does not
// mark the workspace revoked (MarkDemoWorkspaceRevoked), which comes once
// the sessions are ended. It is idempotent: a workspace already retired, or
// never made, changes nothing. It returns the addresses it retired.
func (s *SQLite) RetireDemoWorkspace(ctx context.Context, id string, now time.Time) ([]string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	rows, err := tx.QueryContext(ctx, `SELECT address FROM demo_personas WHERE workspace = ?`, id)
	if err != nil {
		return nil, err
	}
	var addrs []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			rows.Close()
			return nil, err
		}
		addrs = append(addrs, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM demo_handoffs WHERE workspace = ?`, id); err != nil {
		return nil, err
	}
	for _, a := range addrs {
		for _, q := range []string{
			`DELETE FROM codes WHERE email = ?`,
			`DELETE FROM code_attempts WHERE email = ?`,
			`DELETE FROM role_assignments WHERE kind = 'person' AND ref = ?`,
			`DELETE FROM demo_personas WHERE address = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, a); err != nil {
				return nil, err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO demo_tombstones (address, retired_at) VALUES (?, ?)`, a, now.Unix()); err != nil {
			return nil, err
		}
	}
	return addrs, tx.Commit()
}

// ExpiredDemoWorkspaces lists the live workspaces whose expiry has passed
// at now.
func (s *SQLite) ExpiredDemoWorkspaces(ctx context.Context, now time.Time) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM demo_workspaces WHERE revoked_at = 0 AND expires_at <= ? ORDER BY expires_at`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// DemoTombstoned reports whether an address has been retired.
func (s *SQLite) DemoTombstoned(ctx context.Context, address string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM demo_tombstones WHERE address = ?`, address).Scan(&n)
	return n > 0, err
}

// DemoPersonaByAddress returns the live persona with this address and its
// workspace; ok is false for an address no live persona holds.
func (s *SQLite) DemoPersonaByAddress(ctx context.Context, address string) (DemoPersona, string, bool, error) {
	var p DemoPersona
	var ws string
	err := s.db.QueryRowContext(ctx, `SELECT uid, key, name, address, workspace FROM demo_personas WHERE address = ?`, address).Scan(&p.UID, &p.Key, &p.Name, &p.Address, &ws)
	if errors.Is(err, sql.ErrNoRows) {
		return p, "", false, nil
	}
	return p, ws, err == nil, err
}

// PruneDemoTombstones deletes the tombstones of addresses retired before
// cutoff.
func (s *SQLite) PruneDemoTombstones(ctx context.Context, cutoff time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM demo_tombstones WHERE retired_at < ?`, cutoff.Unix())
	return err
}

// MarkDemoWorkspaceRevoked marks a workspace revoked, once; a later call
// keeps the first time.
func (s *SQLite) MarkDemoWorkspaceRevoked(ctx context.Context, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE demo_workspaces SET revoked_at = ? WHERE id = ? AND revoked_at = 0`, now.Unix(), id)
	return err
}

// DemoHandoff is a handoff's record.
type DemoHandoff struct {
	Workspace string
	UID       string
	Redirect  string
	Expires   time.Time
}

// ErrHandoffsFull refuses a handoff for a workspace that already holds max
// unused ones.
var ErrHandoffsFull = errors.New("the workspace holds as many unused handoffs as it may")

// CreateDemoHandoff stores a handoff under the hash of its token, for a live
// persona of a live workspace, refusing it with ErrHandoffsFull when the
// workspace holds max unexpired ones. ok is false when the persona is not a
// live persona of that workspace.
func (s *SQLite) CreateDemoHandoff(ctx context.Context, hash []byte, h DemoHandoff, max int, now time.Time) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM demo_personas p JOIN demo_workspaces w ON w.id = p.workspace
		WHERE p.uid = ? AND p.workspace = ? AND w.revoked_at = 0 AND w.expires_at > ?`, h.UID, h.Workspace, now.Unix()).Scan(&n); err != nil {
		return false, err
	}
	if n == 0 {
		return false, nil
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM demo_handoffs WHERE workspace = ? AND nonce = '' AND expires_at > ?`, h.Workspace, now.Unix()).Scan(&n); err != nil {
		return false, err
	}
	if n >= max {
		return false, ErrHandoffsFull
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO demo_handoffs (hash, workspace, uid, rd, expires_at) VALUES (?, ?, ?, ?, ?)`,
		hash, h.Workspace, h.UID, h.Redirect, h.Expires.Unix()); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// ConsumeDemoHandoff marks the handoff with this hash used, recording the
// sign-in state's nonce on it, and returns it with its persona, once: a
// second call, an expired handoff, or one whose persona has been retired,
// finds nothing.
func (s *SQLite) ConsumeDemoHandoff(ctx context.Context, hash []byte, nonce string, now time.Time) (DemoHandoff, DemoPersona, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return DemoHandoff{}, DemoPersona{}, false, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var h DemoHandoff
	var exp int64
	err = tx.QueryRowContext(ctx, `UPDATE demo_handoffs SET nonce = ?, consumed_at = ? WHERE hash = ? AND nonce = '' RETURNING workspace, uid, rd, expires_at`,
		nonce, now.Unix(), hash).Scan(&h.Workspace, &h.UID, &h.Redirect, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return h, DemoPersona{}, false, nil
	}
	if err != nil {
		return h, DemoPersona{}, false, err
	}
	h.Expires = time.Unix(exp, 0)
	if err := tx.Commit(); err != nil {
		return h, DemoPersona{}, false, err
	}
	if !now.Before(h.Expires) {
		return h, DemoPersona{}, false, nil
	}
	var p DemoPersona
	err = s.db.QueryRowContext(ctx, `SELECT p.uid, p.key, p.name, p.address FROM demo_personas p JOIN demo_workspaces w ON w.id = p.workspace
		WHERE p.uid = ? AND p.workspace = ? AND w.revoked_at = 0 AND w.expires_at > ?`, h.UID, h.Workspace, now.Unix()).Scan(&p.UID, &p.Key, &p.Name, &p.Address)
	if errors.Is(err, sql.ErrNoRows) {
		return h, p, false, nil
	}
	return h, p, err == nil, err
}

// PruneDemoHandoffs deletes the unused handoffs that have expired at now,
// and the used ones whose sign-in state could no longer be live at now
// (used before stateCutoff).
func (s *SQLite) PruneDemoHandoffs(ctx context.Context, now, stateCutoff time.Time) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM demo_handoffs WHERE (nonce = '' AND expires_at <= ?) OR (nonce != '' AND consumed_at < ?)`, now.Unix(), stateCutoff.Unix())
	return err
}

// DemoHandoffStarted reports whether a used handoff carries nonce, for the
// live persona holding address, used no earlier than since: the sign-in
// state naming nonce is one that handoff began.
func (s *SQLite) DemoHandoffStarted(ctx context.Context, nonce, address string, since time.Time) (bool, error) {
	if nonce == "" {
		return false, nil
	}
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM demo_handoffs h JOIN demo_personas p ON p.uid = h.uid AND p.workspace = h.workspace
		WHERE h.nonce = ? AND p.address = ? AND h.consumed_at >= ?`, nonce, address, since.Unix()).Scan(&n)
	return n > 0, err
}
