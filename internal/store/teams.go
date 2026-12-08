// Teams: the isolated accounts of a @team app (roles.App.Team).
//
// A team belongs to one app, and its ID is the signed note's team
// claim. A person (one address) may be a member of several teams of an
// app; each membership is a separate account in the app, keyed there by
// (team, sub). Roles are given within a team, to one member, and give
// nothing anywhere else. A retired team's row is kept, so its ID is
// never given to another team of the app.

package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// teamSchema holds the team tables, made at every open. Every
// table is new with this release, so an earlier release started on the
// database ignores them, and a person they would let in is refused there,
// the safe direction.
//
// team_choices keeps the team a session has chosen in each app,
// by the session's row; a session that ends takes its choices with it.
// team_use and team_unused_notices are the access review's clock
// and notices for each (team, role, person).
const teamSchema = `
CREATE TABLE IF NOT EXISTS teams (
	app        TEXT NOT NULL,
	id         TEXT NOT NULL,
	name       TEXT NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	retired_at INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (app, id)
);
CREATE TABLE IF NOT EXISTS team_members (
	app        TEXT NOT NULL,
	team  TEXT NOT NULL,
	email      TEXT NOT NULL,
	until      INTEGER NOT NULL DEFAULT 0,
	created_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	PRIMARY KEY (app, team, email),
	FOREIGN KEY (app, team) REFERENCES teams(app, id)
);
CREATE TABLE IF NOT EXISTS team_roles (
	app        TEXT NOT NULL,
	team  TEXT NOT NULL,
	email      TEXT NOT NULL,
	role       TEXT NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	PRIMARY KEY (app, team, email, role),
	FOREIGN KEY (app, team, email) REFERENCES team_members(app, team, email) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS team_choices (
	session_id INTEGER NOT NULL,
	app        TEXT NOT NULL,
	team  TEXT NOT NULL,
	PRIMARY KEY (session_id, app),
	FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS team_use (
	app       TEXT NOT NULL,
	team TEXT NOT NULL,
	email     TEXT NOT NULL,
	last_used INTEGER NOT NULL,
	PRIMARY KEY (app, team, email)
);
CREATE TABLE IF NOT EXISTS team_unused_notices (
	app       TEXT NOT NULL,
	team TEXT NOT NULL,
	email     TEXT NOT NULL,
	role      TEXT NOT NULL,
	basis     INTEGER NOT NULL,
	sent_at   INTEGER NOT NULL,
	PRIMARY KEY (app, team, email, role, basis)
);`

// Team is one team of a @team app. ID is the team claim
// (assertion.ValidTeam); Name is shown to administrators and to the
// team's own members. RetiredAt is zero while the team is in use.
type Team struct {
	App, ID, Name string
	CreatedBy     string
	CreatedAt     time.Time
	RetiredAt     time.Time
}

// TeamMember is one person's membership of one team. Until is
// zero for none.
type TeamMember struct {
	App, Team, Email string
	Until            time.Time
	CreatedBy        string
	CreatedAt        time.Time
}

// TeamRole is one role one member holds in one team.
type TeamRole struct {
	App, Team, Email, Role string
	CreatedBy              string
	CreatedAt              time.Time
}

// TeamUseKey names one person's use of one team of one app.
type TeamUseKey struct{ App, Team, Email string }

// TeamNotice is the notice sent before an unused team role is
// removed; Basis is when the role's clock started.
type TeamNotice struct {
	App, Team, Email, Role string
	Basis, SentAt          time.Time
}

// TeamStore is the teams' part of Store. A creation
// (CreateTeam) and every removal (RetireTeam,
// RemoveTeamMember, NarrowTeamMember, TakeTeamRole,
// RemoveUnusedTeamRoles) are recorded in the restore ledger by the
// restore guard's wrapper, so that each is made again after a restore: a
// creation as a retired team (ReserveTeamID), so that its ID is
// never used again.
type TeamStore interface {
	CreateTeam(ctx context.Context, w Team, e AdminEvent) error
	RetireTeam(ctx context.Context, app, id string, at time.Time, e *AdminEvent) error
	ReserveTeamID(ctx context.Context, app, id string, at time.Time) error
	ListTeams(ctx context.Context) ([]Team, error)
	PutTeamMember(ctx context.Context, m TeamMember, e AdminEvent) error
	RemoveTeamMember(ctx context.Context, app, team, email string, e *AdminEvent) error
	NarrowTeamMember(ctx context.Context, app, team, email string, until time.Time) error
	ListTeamMembers(ctx context.Context) ([]TeamMember, error)
	GiveTeamRole(ctx context.Context, r TeamRole, e AdminEvent) error
	TakeTeamRole(ctx context.Context, app, team, email, role string, e *AdminEvent) error
	ListTeamRoles(ctx context.Context) ([]TeamRole, error)
	SetTeamChoice(ctx context.Context, sid int64, app, team string) error
	TeamChoice(ctx context.Context, sid int64, app string) (string, error)
	ClearTeamChoice(ctx context.Context, sid int64, app string) error
	RecordTeamUse(ctx context.Context, app, team, email string, at time.Time) error
	ListTeamUse(ctx context.Context) (map[TeamUseKey]time.Time, error)
	MarkTeamNotice(ctx context.Context, n TeamNotice) (bool, error)
	ListTeamNotices(ctx context.Context) ([]TeamNotice, error)
	RemoveUnusedTeamRoles(ctx context.Context, take []TeamRole, events []AdminEvent) ([]TeamRole, error)
	PruneTeamReview(ctx context.Context, before time.Time) error
}

var (
	// ErrTeamExists refuses a team whose ID its app has used
	// already, retired or not.
	ErrTeamExists = errors.New("the app has used this team ID already")
	// ErrNoSuchTeam refuses a membership or role in a team that
	// does not exist or has been retired.
	ErrNoSuchTeam = errors.New("no such team")
	// ErrNotAMember refuses a role for someone who is not a member of the
	// team.
	ErrNotAMember = errors.New("not a member of the team")
)

// CreateTeam adds a team, with its event, in one transaction. An
// ID the app has used before, even for a team since retired, is
// refused with ErrTeamExists.
func (s *SQLite) CreateTeam(ctx context.Context, w Team, e AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	res, err := tx.ExecContext(ctx,
		`INSERT INTO teams (app, id, name, created_by, created_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(app, id) DO NOTHING`,
		w.App, w.ID, w.Name, w.CreatedBy, w.CreatedAt.Unix())
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrTeamExists
	}
	if err := insertAdminEvent(ctx, tx, e); err != nil {
		return err
	}
	return tx.Commit()
}

// RetireTeam retires a team: its members and their roles are
// deleted, every session's choice of it is forgotten, and its row is kept,
// marked retired, so the ID is never used again. A team the database
// does not hold (a restore from before it was made) is inserted retired, for
// the same reason. Retiring one already retired changes nothing. e, when
// not nil, is recorded in the same transaction.
func (s *SQLite) RetireTeam(ctx context.Context, app, id string, at time.Time, e *AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO teams (app, id, name, created_at, retired_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(app, id) DO UPDATE SET retired_at = CASE WHEN retired_at = 0 THEN excluded.retired_at ELSE retired_at END`,
		app, id, id, at.Unix(), at.Unix()); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM team_roles WHERE app = ? AND team = ?`,
		`DELETE FROM team_members WHERE app = ? AND team = ?`,
		`DELETE FROM team_choices WHERE app = ? AND team = ?`,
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

// ReserveTeamID keeps an ID the app has used: when the database holds
// no team with it, one is inserted retired, so the ID can never be
// given to another team. A team the database holds is left as it
// is. It is the restore ledger's replay of a creation.
func (s *SQLite) ReserveTeamID(ctx context.Context, app, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO teams (app, id, name, created_at, retired_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(app, id) DO NOTHING`,
		app, id, id, at.Unix(), at.Unix())
	return err
}

// ListTeams returns every team, retired ones included, by app and
// ID.
func (s *SQLite) ListTeams(ctx context.Context) ([]Team, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT app, id, name, created_by, created_at, retired_at FROM teams ORDER BY app, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Team
	for rows.Next() {
		var w Team
		var created, retired int64
		if err := rows.Scan(&w.App, &w.ID, &w.Name, &w.CreatedBy, &created, &retired); err != nil {
			return nil, err
		}
		w.CreatedAt, w.RetiredAt = time.Unix(created, 0), timeOrZero(retired)
		out = append(out, w)
	}
	return out, rows.Err()
}

// liveTeam reports whether the team exists and is not retired.
func liveTeam(ctx context.Context, q querier, app, id string) (bool, error) {
	var retired int64
	err := q.QueryRowContext(ctx, `SELECT retired_at FROM teams WHERE app = ? AND id = ?`, app, id).Scan(&retired)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && retired == 0, err
}

// PutTeamMember adds a member to a team, or sets the end of an
// existing membership, with its event, in one transaction. A team that
// does not exist or has been retired is refused with ErrNoSuchTeam.
func (s *SQLite) PutTeamMember(ctx context.Context, m TeamMember, e AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if ok, err := liveTeam(ctx, tx, m.App, m.Team); err != nil {
		return err
	} else if !ok {
		return ErrNoSuchTeam
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO team_members (app, team, email, until, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(app, team, email) DO UPDATE SET until = excluded.until`,
		m.App, m.Team, strings.ToLower(m.Email), unixOrZero(m.Until), m.CreatedBy, m.CreatedAt.Unix()); err != nil {
		return err
	}
	if err := insertAdminEvent(ctx, tx, e); err != nil {
		return err
	}
	return tx.Commit()
}

// RemoveTeamMember deletes a membership with the member's roles in that
// team, and no other, forgets every choice of that team by the
// member's sessions, and records e when it is not nil. Removing a
// membership that is not there changes nothing but the record.
func (s *SQLite) RemoveTeamMember(ctx context.Context, app, team, email string, e *AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	email = strings.ToLower(email)
	for _, q := range []string{
		`DELETE FROM team_roles WHERE app = ? AND team = ? AND email = ?`,
		`DELETE FROM team_members WHERE app = ? AND team = ? AND email = ?`,
		`DELETE FROM team_choices WHERE app = ? AND team = ? AND session_id IN (SELECT id FROM sessions WHERE email = ?)`,
	} {
		if _, err := tx.ExecContext(ctx, q, app, team, email); err != nil {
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

// NarrowTeamMember brings a membership's end forward to until, and
// leaves one that already ends sooner, or is not there, alone. It is the
// restore ledger's replay of an end brought forward.
func (s *SQLite) NarrowTeamMember(ctx context.Context, app, team, email string, until time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE team_members SET until = ? WHERE app = ? AND team = ? AND email = ? AND (until = 0 OR until > ?)`,
		until.Unix(), app, team, strings.ToLower(email), until.Unix())
	return err
}

// ListTeamMembers returns every membership.
func (s *SQLite) ListTeamMembers(ctx context.Context) ([]TeamMember, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT app, team, email, until, created_by, created_at FROM team_members ORDER BY app, team, email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TeamMember
	for rows.Next() {
		var m TeamMember
		var until, created int64
		if err := rows.Scan(&m.App, &m.Team, &m.Email, &until, &m.CreatedBy, &created); err != nil {
			return nil, err
		}
		m.Until, m.CreatedAt = timeOrZero(until), time.Unix(created, 0)
		out = append(out, m)
	}
	return out, rows.Err()
}

// GiveTeamRole gives a member a role in their team, with its
// event, in one transaction. Someone who is not a member of a live
// team is refused with ErrNotAMember; a role already held is left as
// it is, and its event is still recorded.
func (s *SQLite) GiveTeamRole(ctx context.Context, r TeamRole, e AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	email := strings.ToLower(r.Email)
	if ok, err := liveTeam(ctx, tx, r.App, r.Team); err != nil {
		return err
	} else if !ok {
		return ErrNotAMember
	}
	var one int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM team_members WHERE app = ? AND team = ? AND email = ?`,
		r.App, r.Team, email).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotAMember
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO team_roles (app, team, email, role, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(app, team, email, role) DO NOTHING`,
		r.App, r.Team, email, r.Role, r.CreatedBy, r.CreatedAt.Unix()); err != nil {
		return err
	}
	if err := insertAdminEvent(ctx, tx, e); err != nil {
		return err
	}
	return tx.Commit()
}

// TakeTeamRole takes one role from one member of one team, and
// records e when it is not nil. The member's roles in other teams are
// never touched.
func (s *SQLite) TakeTeamRole(ctx context.Context, app, team, email, role string, e *AdminEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM team_roles WHERE app = ? AND team = ? AND email = ? AND role = ?`,
		app, team, strings.ToLower(email), role); err != nil {
		return err
	}
	if e != nil {
		if err := insertAdminEvent(ctx, tx, *e); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListTeamRoles returns every role held in every team.
func (s *SQLite) ListTeamRoles(ctx context.Context) ([]TeamRole, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT app, team, email, role, created_by, created_at FROM team_roles ORDER BY app, team, email, role`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TeamRole
	for rows.Next() {
		var r TeamRole
		var created int64
		if err := rows.Scan(&r.App, &r.Team, &r.Email, &r.Role, &r.CreatedBy, &created); err != nil {
			return nil, err
		}
		r.CreatedAt = time.Unix(created, 0)
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetTeamChoice records that session sid has chosen team in
// app, replacing an earlier choice. The caller checks the membership; the
// choice is checked against it again at every request.
func (s *SQLite) SetTeamChoice(ctx context.Context, sid int64, app, team string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO team_choices (session_id, app, team) VALUES (?, ?, ?)
		 ON CONFLICT(session_id, app) DO UPDATE SET team = excluded.team`,
		sid, app, team)
	return err
}

// TeamChoice returns the team session sid has chosen in app, or
// "" for none.
func (s *SQLite) TeamChoice(ctx context.Context, sid int64, app string) (string, error) {
	var team string
	err := s.db.QueryRowContext(ctx, `SELECT team FROM team_choices WHERE session_id = ? AND app = ?`, sid, app).Scan(&team)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return team, err
}

// ClearTeamChoice forgets session sid's choice in app.
func (s *SQLite) ClearTeamChoice(ctx context.Context, sid int64, app string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM team_choices WHERE session_id = ? AND app = ?`, sid, app)
	return err
}

// RecordTeamUse records that email was admitted to team of app
// at at. A later time replaces an earlier one, never the other way round.
func (s *SQLite) RecordTeamUse(ctx context.Context, app, team, email string, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO team_use (app, team, email, last_used) VALUES (?, ?, ?, ?)
		 ON CONFLICT(app, team, email) DO UPDATE SET last_used = MAX(last_used, excluded.last_used)`,
		app, team, strings.ToLower(email), at.Unix())
	return err
}

// ListTeamUse returns every member's last use of every team.
func (s *SQLite) ListTeamUse(ctx context.Context) (map[TeamUseKey]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT app, team, email, last_used FROM team_use`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[TeamUseKey]time.Time{}
	for rows.Next() {
		var k TeamUseKey
		var at int64
		if err := rows.Scan(&k.App, &k.Team, &k.Email, &at); err != nil {
			return nil, err
		}
		out[k] = time.Unix(at, 0)
	}
	return out, rows.Err()
}

// MarkTeamNotice records a notice, and reports false when the same
// role had already been sent one on the same basis, so each is sent once.
func (s *SQLite) MarkTeamNotice(ctx context.Context, n TeamNotice) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO team_unused_notices (app, team, email, role, basis, sent_at) VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(app, team, email, role, basis) DO NOTHING`,
		n.App, n.Team, strings.ToLower(n.Email), n.Role, n.Basis.Unix(), n.SentAt.Unix())
	if err != nil {
		return false, err
	}
	k, err := res.RowsAffected()
	return k > 0, err
}

// ListTeamNotices returns every recorded team notice.
func (s *SQLite) ListTeamNotices(ctx context.Context) ([]TeamNotice, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT app, team, email, role, basis, sent_at FROM team_unused_notices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TeamNotice
	for rows.Next() {
		var n TeamNotice
		var basis, sent int64
		if err := rows.Scan(&n.App, &n.Team, &n.Email, &n.Role, &basis, &sent); err != nil {
			return nil, err
		}
		n.Basis, n.SentAt = time.Unix(basis, 0), time.Unix(sent, 0)
		out = append(out, n)
	}
	return out, rows.Err()
}

// RemoveUnusedTeamRoles removes each team role in take only if it
// is still exactly as the access review read it (the same created_at), and
// records its event with it, in one transaction. It returns the roles
// removed.
func (s *SQLite) RemoveUnusedTeamRoles(ctx context.Context, take []TeamRole, events []AdminEvent) ([]TeamRole, error) {
	if len(take) != len(events) {
		return nil, ErrInvalidAssignment
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var removed []TeamRole
	for i, r := range take {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM team_roles WHERE app = ? AND team = ? AND email = ? AND role = ? AND created_at = ?`,
			r.App, r.Team, strings.ToLower(r.Email), r.Role, r.CreatedAt.Unix())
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

// PruneTeamReview deletes the team uses and notices older than
// before.
func (s *SQLite) PruneTeamReview(ctx context.Context, before time.Time) error {
	for _, q := range []string{
		`DELETE FROM team_use WHERE last_used < ?`,
		`DELETE FROM team_unused_notices WHERE sent_at < ?`,
	} {
		if _, err := s.db.ExecContext(ctx, q, before.Unix()); err != nil {
			return err
		}
	}
	return nil
}
