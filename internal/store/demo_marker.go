package store

import (
	"database/sql"
	"errors"
	"time"
)

// demoMarkerSchema is the table a demonstration build writes into a new
// database, with one row, so that a demonstration database and a standard
// one can never be mistaken for each other.
const demoMarkerSchema = `
CREATE TABLE IF NOT EXISTS demo_marker (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	created_at INTEGER NOT NULL
);`

// ErrDemoDatabase is the standard build's refusal of a database a
// demonstration build made, and ErrNotDemoDatabase the demonstration
// build's refusal of any other non-empty database.
var (
	ErrDemoDatabase    = errors.New("this database was made by a demonstration gateway, and the standard gateway refuses it; restore this gateway's own database")
	ErrNotDemoDatabase = errors.New("this database was not made by a demonstration gateway, and the demonstration gateway refuses it; give it an empty database of its own")
)

// rowQueryer is a database or a transaction.
type rowQueryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

// hasDemoMarker reports whether the database holds the demonstration marker
// table, whatever its rows.
func hasDemoMarker(q rowQueryer) (bool, error) {
	var n int
	err := q.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'demo_marker'`).Scan(&n)
	return n > 0, err
}

// checkDemoMarker makes the refusals both ways, reading only: the standard
// build refuses a marked database, and a demonstration build refuses one
// with tables but no marker. empty is whether the database has no tables
// yet; a demonstration build marks such a database (markDemo).
func checkDemoMarker(q rowQueryer, empty bool) error {
	marked, err := hasDemoMarker(q)
	if err != nil {
		return err
	}
	switch {
	case !demoBuild && marked:
		return ErrDemoDatabase
	case demoBuild && !marked && !empty:
		return ErrNotDemoDatabase
	}
	return nil
}

// markDemo writes the marker into a new demonstration database, in the
// schema's transaction.
func markDemo(tx *sql.Tx) error {
	if !demoBuild {
		return nil
	}
	if _, err := tx.Exec(demoMarkerSchema); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO demo_marker (id, created_at) VALUES (1, ?)`, time.Now().Unix()); err != nil {
		return err
	}
	// The demonstration's own tables (personas_demo.go).
	return demoTables(tx)
}
