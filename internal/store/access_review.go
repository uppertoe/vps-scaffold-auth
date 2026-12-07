// Records for the automatic access review: when each person last used each
// app, the notices sent before an unused role is removed, and the weekly
// summaries sent to the administrators.

package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// accessReviewSchema holds the access review's tables, made at every open.
// role_use keeps one row per person and app: the start of the latest day on
// which the person was admitted to the app (the gateway writes it at most
// once a day for each pair). unused_notices keeps one row per notice, keyed
// by the grant and the time its clock started (basis), so a person who uses
// the app after a notice is sent a new one before a later removal.
const accessReviewSchema = `
CREATE TABLE IF NOT EXISTS role_use (
	email     TEXT NOT NULL,
	app       TEXT NOT NULL,
	last_used INTEGER NOT NULL,
	PRIMARY KEY (email, app)
);
CREATE TABLE IF NOT EXISTS unused_notices (
	app     TEXT NOT NULL,
	role    TEXT NOT NULL,
	ref     TEXT NOT NULL,
	basis   INTEGER NOT NULL,
	sent_at INTEGER NOT NULL,
	PRIMARY KEY (app, role, ref, basis)
);
CREATE TABLE IF NOT EXISTS access_summaries (
	week    TEXT PRIMARY KEY,
	sent_at INTEGER NOT NULL
);`

// RoleUseKey names one person's use of one app.
type RoleUseKey struct{ Email, App string }

// UnusedNotice is the notice sent before an unused person grant is removed.
// Basis is the time the grant's clock started when the notice was sent.
type UnusedNotice struct {
	App, Role, Ref string
	Basis, SentAt  time.Time
}

// RecordRoleUse records that email was admitted to app at at. A later time
// replaces an earlier one, never the other way round.
func (s *SQLite) RecordRoleUse(ctx context.Context, email, app string, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO role_use (email, app, last_used) VALUES (?, ?, ?)
		 ON CONFLICT(email, app) DO UPDATE SET last_used = MAX(last_used, excluded.last_used)`,
		strings.ToLower(email), app, at.Unix())
	return err
}

// ListRoleUse returns every person's last use of every app.
func (s *SQLite) ListRoleUse(ctx context.Context) (map[RoleUseKey]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT email, app, last_used FROM role_use`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[RoleUseKey]time.Time{}
	for rows.Next() {
		var k RoleUseKey
		var at int64
		if err := rows.Scan(&k.Email, &k.App, &at); err != nil {
			return nil, err
		}
		out[k] = time.Unix(at, 0)
	}
	return out, rows.Err()
}

// LastRoleUse returns when email last used app, or the zero time.
func (s *SQLite) LastRoleUse(ctx context.Context, email, app string) (time.Time, error) {
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT last_used FROM role_use WHERE email = ? AND app = ?`,
		strings.ToLower(email), app).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(at, 0), nil
}

// MarkUnusedNotice records a notice, and reports false when the same grant
// had already been sent one on the same basis, so each is sent once.
func (s *SQLite) MarkUnusedNotice(ctx context.Context, n UnusedNotice) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO unused_notices (app, role, ref, basis, sent_at) VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(app, role, ref, basis) DO NOTHING`,
		n.App, n.Role, strings.ToLower(n.Ref), n.Basis.Unix(), n.SentAt.Unix())
	if err != nil {
		return false, err
	}
	k, err := res.RowsAffected()
	return k > 0, err
}

// ListUnusedNotices returns every recorded notice.
func (s *SQLite) ListUnusedNotices(ctx context.Context) ([]UnusedNotice, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT app, role, ref, basis, sent_at FROM unused_notices`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UnusedNotice
	for rows.Next() {
		var n UnusedNotice
		var basis, sent int64
		if err := rows.Scan(&n.App, &n.Role, &n.Ref, &basis, &sent); err != nil {
			return nil, err
		}
		n.Basis, n.SentAt = time.Unix(basis, 0), time.Unix(sent, 0)
		out = append(out, n)
	}
	return out, rows.Err()
}

// MarkAccessSummary records the week's summary, and reports false when it
// had been recorded already, so each week's is sent once.
func (s *SQLite) MarkAccessSummary(ctx context.Context, week string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO access_summaries (week, sent_at) VALUES (?, ?) ON CONFLICT(week) DO NOTHING`, week, at.Unix())
	if err != nil {
		return false, err
	}
	k, err := res.RowsAffected()
	return k > 0, err
}

// ListAdminEventsBy returns the admin events actor recorded at or after
// since, oldest first.
func (s *SQLite) ListAdminEventsBy(ctx context.Context, actor string, since time.Time) ([]AdminEvent, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, actor, action, target, detail, client_ip, user_agent, created_at
		 FROM admin_events WHERE actor = ? AND created_at >= ? ORDER BY created_at, id`, actor, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminEvent
	for rows.Next() {
		var e AdminEvent
		var ts int64
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.ClientIP, &e.UserAgent, &ts); err != nil {
			return nil, err
		}
		e.CreatedAt = time.Unix(ts, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneAccessReview deletes the uses, notices and summaries older than
// before.
func (s *SQLite) PruneAccessReview(ctx context.Context, before time.Time) error {
	for _, q := range []string{
		`DELETE FROM role_use WHERE last_used < ?`,
		`DELETE FROM unused_notices WHERE sent_at < ?`,
		`DELETE FROM access_summaries WHERE sent_at < ?`,
	} {
		if _, err := s.db.ExecContext(ctx, q, before.Unix()); err != nil {
			return err
		}
	}
	return nil
}

// RemoveUnusedGrants removes each person grant in take only if it is still
// exactly as the access review read it (the same created_at and until), and
// records its event with it, in one transaction. A grant given again, or
// removed and given anew, since it was read has a later created_at and is
// kept. It returns the grants removed.
func (s *SQLite) RemoveUnusedGrants(ctx context.Context, take []RoleAssignment, events []AdminEvent) ([]RoleAssignment, error) {
	if len(take) != len(events) {
		return nil, ErrInvalidAssignment
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var removed []RoleAssignment
	for i, a := range take {
		var until int64
		if !a.Until.IsZero() {
			until = a.Until.Unix()
		}
		res, err := tx.ExecContext(ctx,
			`DELETE FROM role_assignments
			 WHERE app = ? AND role = ? AND kind = ? AND ref = ? AND created_at = ? AND until = ?`,
			a.App, a.Role, AssignPerson, strings.ToLower(a.Ref), a.CreatedAt.Unix(), until)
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
		removed = append(removed, a)
	}
	return removed, tx.Commit()
}

// AccessSummarySent reports whether the week's summary has been recorded.
func (s *SQLite) AccessSummarySent(ctx context.Context, week string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM access_summaries WHERE week = ?`, week).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
