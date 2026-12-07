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
);`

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
// rows are deleted, and a tombstone is kept for each address. It does not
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
