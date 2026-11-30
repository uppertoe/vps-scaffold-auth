package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

// A new database that fails before its schema commits is left empty at
// version 0, never marked 1 with part of the schema, and opens normally next
// time.
func TestNewSchemaIsAllOrNothing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "auth.db")
	beforeSchemaCommit = func() error { return errors.New("crash") }
	_, err := OpenSQLite(p)
	beforeSchemaCommit = nil
	if err == nil {
		t.Fatal("the open succeeded despite the failure before commit")
	}
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	var v, n int
	db.QueryRow(`PRAGMA user_version`).Scan(&v)
	db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table'`).Scan(&n)
	db.Close()
	if v != 0 || n != 0 {
		t.Fatalf("after the failure: user_version=%d, tables=%d; want 0 and 0", v, n)
	}
	s, err := OpenSQLite(p)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	s.Close()
}
