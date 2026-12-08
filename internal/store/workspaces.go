// Workspaces: the isolated accounts of a @tenant app (roles.App.Tenant).
//
// A workspace belongs to one app, and its ID is the signed note's tenant
// claim. A person (one address) may be a member of several workspaces of an
// app; each membership is a separate account in the app, keyed there by
// (tenant, sub). Roles are given within a workspace, to one member, and give
// nothing anywhere else. A retired workspace's row is kept, so its ID is
// never given to another workspace of the app.

package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// workspaceSchema holds the workspace tables, made at every open. Every
// table is new with this release, so an earlier release started on the
// database ignores them, and a person they would let in is refused there,
// the safe direction.
//
// workspace_choices keeps the workspace a session has chosen in each app,
// by the session's row; a session that ends takes its choices with it.
// workspace_use and workspace_unused_notices are the access review's clock
// and notices for each (workspace, role, person).
const workspaceSchema = `
CREATE TABLE IF NOT EXISTS workspaces (
	app        TEXT NOT NULL,
	id         TEXT NOT NULL,
	name       TEXT NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	retired_at INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (app, id)
);
CREATE TABLE IF NOT EXISTS workspace_members (
	app        TEXT NOT NULL,
	workspace  TEXT NOT NULL,
	email      TEXT NOT NULL,
	until      INTEGER NOT NULL DEFAULT 0,
	created_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	PRIMARY KEY (app, workspace, email),
	FOREIGN KEY (app, workspace) REFERENCES workspaces(app, id)
);
CREATE TABLE IF NOT EXISTS workspace_roles (
	app        TEXT NOT NULL,
	workspace  TEXT NOT NULL,
	email      TEXT NOT NULL,
	role       TEXT NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	PRIMARY KEY (app, workspace, email, role),
	FOREIGN KEY (app, workspace, email) REFERENCES workspace_members(app, workspace, email) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS workspace_choices (
	session_id INTEGER NOT NULL,
	app        TEXT NOT NULL,
	workspace  TEXT NOT NULL,
	PRIMARY KEY (session_id, app),
	FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS workspace_use (
	app       TEXT NOT NULL,
	workspace TEXT NOT NULL,
	email     TEXT NOT NULL,
	last_used INTEGER NOT NULL,
	PRIMARY KEY (app, workspace, email)
);
CREATE TABLE IF NOT EXISTS workspace_unused_notices (
	app       TEXT NOT NULL,
	workspace TEXT NOT NULL,
	email     TEXT NOT NULL,
	role      TEXT NOT NULL,
	basis     INTEGER NOT NULL,
	sent_at   INTEGER NOT NULL,
	PRIMARY KEY (app, workspace, email, role, basis)
);`

// Workspace is one workspace of a @tenant app. ID is the tenant claim
// (assertion.ValidTenant); Name is shown to administrators and to the
// workspace's own members. RetiredAt is zero while the workspace is in use.
type Workspace struct {
	App, ID, Name string
	CreatedBy     string
	CreatedAt     time.Time
	RetiredAt     time.Time
}

// WorkspaceMember is one person's membership of one workspace. Until is
// zero for none.
type WorkspaceMember struct {
	App, Workspace, Email string
	Until                 time.Time
	CreatedBy             string
	CreatedAt             time.Time
}

// WorkspaceRole is one role one member holds in one workspace.
type WorkspaceRole struct {
	App, Workspace, Email, Role string
	CreatedBy                   string
	CreatedAt                   time.Time
}

// WorkspaceUseKey names one person's use of one workspace of one app.
type WorkspaceUseKey struct{ App, Workspace, Email string }

// WorkspaceNotice is the notice sent before an unused workspace role is
// removed; Basis is when the role's clock started.
type WorkspaceNotice struct {
	App, Workspace, Email, Role string
	Basis, SentAt               time.Time
}

// WorkspaceStore is the workspaces' part of Store. A creation
// (CreateWorkspace) and every removal (RetireWorkspace,
// RemoveWorkspaceMember, NarrowWorkspaceMember, TakeWorkspaceRole,
// RemoveUnusedWorkspaceRoles) are recorded in the restore ledger by the
// restore guard's wrapper, so that each is made again after a restore: a
// creation as a retired workspace (ReserveWorkspaceID), so that its ID is
// never used again.
type WorkspaceStore interface {
	CreateWorkspace(ctx context.Context, w Workspace, e AdminEvent) error
	RetireWorkspace(ctx context.Context, app, id string, at time.Time, e *AdminEvent) error
	ReserveWorkspaceID(ctx context.Context, app, id string, at time.Time) error
	ListWorkspaces(ctx context.Context) ([]Workspace, error)
	PutWorkspaceMember(ctx context.Context, m WorkspaceMember, e AdminEvent) error
	RemoveWorkspaceMember(ctx context.Context, app, ws, email string, e *AdminEvent) error
	NarrowWorkspaceMember(ctx context.Context, app, ws, email string, until time.Time) error
	ListWorkspaceMembers(ctx context.Context) ([]WorkspaceMember, error)
	GiveWorkspaceRole(ctx context.Context, r WorkspaceRole, e AdminEvent) error
	TakeWorkspaceRole(ctx context.Context, app, ws, email, role string, e *AdminEvent) error
	ListWorkspaceRoles(ctx context.Context) ([]WorkspaceRole, error)
	SetWorkspaceChoice(ctx context.Context, sid int64, app, ws string) error
	WorkspaceChoice(ctx context.Context, sid int64, app string) (string, error)
	ClearWorkspaceChoice(ctx context.Context, sid int64, app string) error
	RecordWorkspaceUse(ctx context.Context, app, ws, email string, at time.Time) error
	ListWorkspaceUse(ctx context.Context) (map[WorkspaceUseKey]time.Time, error)
	MarkWorkspaceNotice(ctx context.Context, n WorkspaceNotice) (bool, error)
	ListWorkspaceNotices(ctx context.Context) ([]WorkspaceNotice, error)
	RemoveUnusedWorkspaceRoles(ctx context.Context, take []WorkspaceRole, events []AdminEvent) ([]WorkspaceRole, error)
	PruneWorkspaceReview(ctx context.Context, before time.Time) error
}

var (
	// ErrWorkspaceExists refuses a workspace whose ID its app has used
	// already, retired or not.
	ErrWorkspaceExists = errors.New("the app has used this workspace ID already")
	// ErrNoSuchWorkspace refuses a membership or role in a workspace that
	// does not exist or has been retired.
	ErrNoSuchWorkspace = errors.New("no such workspace")
	// ErrNotAMember refuses a role for someone who is not a member of the
	// workspace.
	ErrNotAMember = errors.New("not a member of the workspace")
)

// CreateWorkspace adds a workspace, with its event, in one transaction. An
// ID the app has used before, even for a workspace since retired, is
// refused with ErrWorkspaceExists.
func (s *SQLite) CreateWorkspace(ctx context.Context, w Workspace, e AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	res, err := tx.ExecContext(ctx,
		`INSERT INTO workspaces (app, id, name, created_by, created_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(app, id) DO NOTHING`,
		w.App, w.ID, w.Name, w.CreatedBy, w.CreatedAt.Unix())
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrWorkspaceExists
	}
	if err := insertAdminEvent(ctx, tx, e); err != nil {
		return err
	}
	return tx.Commit()
}

// RetireWorkspace retires a workspace: its members and their roles are
// deleted, every session's choice of it is forgotten, and its row is kept,
// marked retired, so the ID is never used again. A workspace the database
// does not hold (a restore from before it was made) is inserted retired, for
// the same reason. Retiring one already retired changes nothing. e, when
// not nil, is recorded in the same transaction.
func (s *SQLite) RetireWorkspace(ctx context.Context, app, id string, at time.Time, e *AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO workspaces (app, id, name, created_at, retired_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(app, id) DO UPDATE SET retired_at = CASE WHEN retired_at = 0 THEN excluded.retired_at ELSE retired_at END`,
		app, id, id, at.Unix(), at.Unix()); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM workspace_roles WHERE app = ? AND workspace = ?`,
		`DELETE FROM workspace_members WHERE app = ? AND workspace = ?`,
		`DELETE FROM workspace_choices WHERE app = ? AND workspace = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, app, id); err != nil {
			return err
		}
	}
	if e != nil {
		if err := insertAdminEvent(ctx, tx, *e); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ReserveWorkspaceID keeps an ID the app has used: when the database holds
// no workspace with it, one is inserted retired, so the ID can never be
// given to another workspace. A workspace the database holds is left as it
// is. It is the restore ledger's replay of a creation.
func (s *SQLite) ReserveWorkspaceID(ctx context.Context, app, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO workspaces (app, id, name, created_at, retired_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(app, id) DO NOTHING`,
		app, id, id, at.Unix(), at.Unix())
	return err
}

// ListWorkspaces returns every workspace, retired ones included, by app and
// ID.
func (s *SQLite) ListWorkspaces(ctx context.Context) ([]Workspace, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT app, id, name, created_by, created_at, retired_at FROM workspaces ORDER BY app, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Workspace
	for rows.Next() {
		var w Workspace
		var created, retired int64
		if err := rows.Scan(&w.App, &w.ID, &w.Name, &w.CreatedBy, &created, &retired); err != nil {
			return nil, err
		}
		w.CreatedAt, w.RetiredAt = time.Unix(created, 0), timeOrZero(retired)
		out = append(out, w)
	}
	return out, rows.Err()
}

// liveWorkspace reports whether the workspace exists and is not retired.
func liveWorkspace(ctx context.Context, q querier, app, id string) (bool, error) {
	var retired int64
	err := q.QueryRowContext(ctx, `SELECT retired_at FROM workspaces WHERE app = ? AND id = ?`, app, id).Scan(&retired)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && retired == 0, err
}

// PutWorkspaceMember adds a member to a workspace, or sets the end of an
// existing membership, with its event, in one transaction. A workspace that
// does not exist or has been retired is refused with ErrNoSuchWorkspace.
func (s *SQLite) PutWorkspaceMember(ctx context.Context, m WorkspaceMember, e AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if ok, err := liveWorkspace(ctx, tx, m.App, m.Workspace); err != nil {
		return err
	} else if !ok {
		return ErrNoSuchWorkspace
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO workspace_members (app, workspace, email, until, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(app, workspace, email) DO UPDATE SET until = excluded.until`,
		m.App, m.Workspace, strings.ToLower(m.Email), unixOrZero(m.Until), m.CreatedBy, m.CreatedAt.Unix()); err != nil {
		return err
	}
	if err := insertAdminEvent(ctx, tx, e); err != nil {
		return err
	}
	return tx.Commit()
}

// RemoveWorkspaceMember deletes a membership with the member's roles in that
// workspace, and no other, forgets every choice of that workspace by the
// member's sessions, and records e when it is not nil. Removing a
// membership that is not there changes nothing but the record.
func (s *SQLite) RemoveWorkspaceMember(ctx context.Context, app, ws, email string, e *AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	email = strings.ToLower(email)
	for _, q := range []string{
		`DELETE FROM workspace_roles WHERE app = ? AND workspace = ? AND email = ?`,
		`DELETE FROM workspace_members WHERE app = ? AND workspace = ? AND email = ?`,
		`DELETE FROM workspace_choices WHERE app = ? AND workspace = ? AND session_id IN (SELECT id FROM sessions WHERE email = ?)`,
	} {
		if _, err := tx.ExecContext(ctx, q, app, ws, email); err != nil {
			return err
		}
	}
	if e != nil {
		if err := insertAdminEvent(ctx, tx, *e); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// NarrowWorkspaceMember brings a membership's end forward to until, and
// leaves one that already ends sooner, or is not there, alone. It is the
// restore ledger's replay of an end brought forward.
func (s *SQLite) NarrowWorkspaceMember(ctx context.Context, app, ws, email string, until time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE workspace_members SET until = ? WHERE app = ? AND workspace = ? AND email = ? AND (until = 0 OR until > ?)`,
		until.Unix(), app, ws, strings.ToLower(email), until.Unix())
	return err
}

// ListWorkspaceMembers returns every membership.
func (s *SQLite) ListWorkspaceMembers(ctx context.Context) ([]WorkspaceMember, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT app, workspace, email, until, created_by, created_at FROM workspace_members ORDER BY app, workspace, email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkspaceMember
	for rows.Next() {
		var m WorkspaceMember
		var until, created int64
		if err := rows.Scan(&m.App, &m.Workspace, &m.Email, &until, &m.CreatedBy, &created); err != nil {
			return nil, err
		}
		m.Until, m.CreatedAt = timeOrZero(until), time.Unix(created, 0)
		out = append(out, m)
	}
	return out, rows.Err()
}

// GiveWorkspaceRole gives a member a role in their workspace, with its
// event, in one transaction. Someone who is not a member of a live
// workspace is refused with ErrNotAMember; a role already held is left as
// it is, and its event is still recorded.
func (s *SQLite) GiveWorkspaceRole(ctx context.Context, r WorkspaceRole, e AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	email := strings.ToLower(r.Email)
	if ok, err := liveWorkspace(ctx, tx, r.App, r.Workspace); err != nil {
		return err
	} else if !ok {
		return ErrNotAMember
	}
	var one int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM workspace_members WHERE app = ? AND workspace = ? AND email = ?`,
		r.App, r.Workspace, email).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotAMember
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO workspace_roles (app, workspace, email, role, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(app, workspace, email, role) DO NOTHING`,
		r.App, r.Workspace, email, r.Role, r.CreatedBy, r.CreatedAt.Unix()); err != nil {
		return err
	}
	if err := insertAdminEvent(ctx, tx, e); err != nil {
		return err
	}
	return tx.Commit()
}

// TakeWorkspaceRole takes one role from one member of one workspace, and
// records e when it is not nil. The member's roles in other workspaces are
// never touched.
func (s *SQLite) TakeWorkspaceRole(ctx context.Context, app, ws, email, role string, e *AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM workspace_roles WHERE app = ? AND workspace = ? AND email = ? AND role = ?`,
		app, ws, strings.ToLower(email), role); err != nil {
		return err
	}
	if e != nil {
		if err := insertAdminEvent(ctx, tx, *e); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListWorkspaceRoles returns every role held in every workspace.
func (s *SQLite) ListWorkspaceRoles(ctx context.Context) ([]WorkspaceRole, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT app, workspace, email, role, created_by, created_at FROM workspace_roles ORDER BY app, workspace, email, role`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkspaceRole
	for rows.Next() {
		var r WorkspaceRole
		var created int64
		if err := rows.Scan(&r.App, &r.Workspace, &r.Email, &r.Role, &r.CreatedBy, &created); err != nil {
			return nil, err
		}
		r.CreatedAt = time.Unix(created, 0)
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetWorkspaceChoice records that session sid has chosen workspace ws in
// app, replacing an earlier choice. The caller checks the membership; the
// choice is checked against it again at every request.
func (s *SQLite) SetWorkspaceChoice(ctx context.Context, sid int64, app, ws string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO workspace_choices (session_id, app, workspace) VALUES (?, ?, ?)
		 ON CONFLICT(session_id, app) DO UPDATE SET workspace = excluded.workspace`,
		sid, app, ws)
	return err
}

// WorkspaceChoice returns the workspace session sid has chosen in app, or
// "" for none.
func (s *SQLite) WorkspaceChoice(ctx context.Context, sid int64, app string) (string, error) {
	var ws string
	err := s.db.QueryRowContext(ctx, `SELECT workspace FROM workspace_choices WHERE session_id = ? AND app = ?`, sid, app).Scan(&ws)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return ws, err
}

// ClearWorkspaceChoice forgets session sid's choice in app.
func (s *SQLite) ClearWorkspaceChoice(ctx context.Context, sid int64, app string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM workspace_choices WHERE session_id = ? AND app = ?`, sid, app)
	return err
}

// RecordWorkspaceUse records that email was admitted to workspace ws of app
// at at. A later time replaces an earlier one, never the other way round.
func (s *SQLite) RecordWorkspaceUse(ctx context.Context, app, ws, email string, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO workspace_use (app, workspace, email, last_used) VALUES (?, ?, ?, ?)
		 ON CONFLICT(app, workspace, email) DO UPDATE SET last_used = MAX(last_used, excluded.last_used)`,
		app, ws, strings.ToLower(email), at.Unix())
	return err
}

// ListWorkspaceUse returns every member's last use of every workspace.
func (s *SQLite) ListWorkspaceUse(ctx context.Context) (map[WorkspaceUseKey]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT app, workspace, email, last_used FROM workspace_use`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[WorkspaceUseKey]time.Time{}
	for rows.Next() {
		var k WorkspaceUseKey
		var at int64
		if err := rows.Scan(&k.App, &k.Workspace, &k.Email, &at); err != nil {
			return nil, err
		}
		out[k] = time.Unix(at, 0)
	}
	return out, rows.Err()
}

// MarkWorkspaceNotice records a notice, and reports false when the same
// role had already been sent one on the same basis, so each is sent once.
func (s *SQLite) MarkWorkspaceNotice(ctx context.Context, n WorkspaceNotice) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO workspace_unused_notices (app, workspace, email, role, basis, sent_at) VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(app, workspace, email, role, basis) DO NOTHING`,
		n.App, n.Workspace, strings.ToLower(n.Email), n.Role, n.Basis.Unix(), n.SentAt.Unix())
	if err != nil {
		return false, err
	}
	k, err := res.RowsAffected()
	return k > 0, err
}

// ListWorkspaceNotices returns every recorded workspace notice.
func (s *SQLite) ListWorkspaceNotices(ctx context.Context) ([]WorkspaceNotice, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT app, workspace, email, role, basis, sent_at FROM workspace_unused_notices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkspaceNotice
	for rows.Next() {
		var n WorkspaceNotice
		var basis, sent int64
		if err := rows.Scan(&n.App, &n.Workspace, &n.Email, &n.Role, &basis, &sent); err != nil {
			return nil, err
		}
		n.Basis, n.SentAt = time.Unix(basis, 0), time.Unix(sent, 0)
		out = append(out, n)
	}
	return out, rows.Err()
}

// RemoveUnusedWorkspaceRoles removes each workspace role in take only if it
// is still exactly as the access review read it (the same created_at), and
// records its event with it, in one transaction. It returns the roles
// removed.
func (s *SQLite) RemoveUnusedWorkspaceRoles(ctx context.Context, take []WorkspaceRole, events []AdminEvent) ([]WorkspaceRole, error) {
	if len(take) != len(events) {
		return nil, ErrInvalidAssignment
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var removed []WorkspaceRole
	for i, r := range take {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM workspace_roles WHERE app = ? AND workspace = ? AND email = ? AND role = ? AND created_at = ?`,
			r.App, r.Workspace, strings.ToLower(r.Email), r.Role, r.CreatedAt.Unix())
		if err != nil {
			return nil, err
		}
		if n, err := res.RowsAffected(); err != nil {
			return nil, err
		} else if n == 0 {
			continue
		}
		if err := insertAdminEvent(ctx, tx, events[i]); err != nil {
			return nil, err
		}
		removed = append(removed, r)
	}
	return removed, tx.Commit()
}

// PruneWorkspaceReview deletes the workspace uses and notices older than
// before.
func (s *SQLite) PruneWorkspaceReview(ctx context.Context, before time.Time) error {
	for _, q := range []string{
		`DELETE FROM workspace_use WHERE last_used < ?`,
		`DELETE FROM workspace_unused_notices WHERE sent_at < ?`,
	} {
		if _, err := s.db.ExecContext(ctx, q, before.Unix()); err != nil {
			return err
		}
	}
	return nil
}
