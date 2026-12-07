//go:build demo

package store

import (
	"errors"
	"path/filepath"
	"testing"
)

// A demonstration build marks a new database, reopens a marked one, and
// refuses a non-empty database without the marker, at open and at
// -check-config.
func TestDemoBuildMarksItsDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.db")
	openClose(t, path)
	if !tableExists(t, path, "demo_marker") {
		t.Fatal("a new demonstration database was not marked")
	}
	openClose(t, path)
	if err := CheckSchema(path); err != nil {
		t.Errorf("CheckSchema on a marked database: %v", err)
	}

	standard := filepath.Join(t.TempDir(), "auth.db")
	openClose(t, standard)
	rawExec(t, standard, `DROP TABLE demo_marker`)
	if _, err := OpenSQLite(standard); !errors.Is(err, ErrNotDemoDatabase) {
		t.Errorf("OpenSQLite on an unmarked database: %v", err)
	}
	if err := CheckSchema(standard); !errors.Is(err, ErrNotDemoDatabase) {
		t.Errorf("CheckSchema on an unmarked database: %v", err)
	}
	if tableExists(t, standard, "demo_marker") {
		t.Error("the refusal marked the database")
	}
}
