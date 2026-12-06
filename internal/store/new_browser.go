// The new-browser notice: whether an address has signed in before, and the
// day's one notice for each address.

package store

import (
	"context"
	"database/sql"
	"time"
)

// newBrowserSchema is a table added after the baseline, made at every open
// like totpSetupSchema; a release from before it ignores it. It holds one row
// for each address sent the new-browser notice on a day (a calendar date in
// the display time zone), so that the notice goes at most once a day for
// each address, across restarts. Rows from earlier days are deleted whenever
// one is added.
const newBrowserSchema = `
CREATE TABLE IF NOT EXISTS new_browser_notices (
	email TEXT NOT NULL,
	day   TEXT NOT NULL,
	PRIMARY KEY (email, day)
);`

// HasLoginBefore reports whether email signed in successfully before before,
// to the second. The partial index idx_auth_events_login answers it alone.
func (s *SQLite) HasLoginBefore(ctx context.Context, email string, before time.Time) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		// The event type and outcome are literals so that SQLite can use the
		// partial index idx_auth_events_login.
		`SELECT 1 FROM auth_events
		 WHERE event_type = 'login' AND outcome = 'ok' AND email = ? AND created_at < ?
		 LIMIT 1`,
		email, before.Unix()).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

// MarkNewBrowserNotice records that email is sent the new-browser notice on
// day, and reports false when it had been recorded already. It deletes the
// rows of earlier days.
func (s *SQLite) MarkNewBrowserNotice(ctx context.Context, email, day string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM new_browser_notices WHERE day < ?`, day); err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO new_browser_notices (email, day) VALUES (?, ?) ON CONFLICT(email, day) DO NOTHING`, email, day)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, tx.Commit()
}

// UnmarkNewBrowserNotice forgets the day's notice for email, after the mail
// relay refused it, so that a later sign-in that day can send it.
func (s *SQLite) UnmarkNewBrowserNotice(ctx context.Context, email, day string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM new_browser_notices WHERE email = ? AND day = ?`, email, day)
	return err
}
