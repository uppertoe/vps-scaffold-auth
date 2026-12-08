//go:build !demo

package store

import (
	"errors"
	"path/filepath"
	"testing"
)

// The standard build refuses a database a demonstration build marked, at
// open and at -check-config, and writes no marker of its own.
func TestStandardBuildRefusesADemoDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.db")
	openClose(t, path)
	if marked := tableExists(t, path, "demo_marker"); marked {
		t.Fatal("the standard build wrote a demonstration marker")
	}
	rawExec(t, path, demoMarkerSchema, `INSERT INTO demo_marker (id, created_at) VALUES (1, 0)`)
	if _, err := OpenSQLite(path); !errors.Is(err, ErrDemoDatabase) {
		t.Errorf("OpenSQLite on a demonstration database: %v", err)
	}
	if err := CheckSchema(path); !errors.Is(err, ErrDemoDatabase) {
		t.Errorf("CheckSchema on a demonstration database: %v", err)
	}
	// The table alone is enough, whatever its rows.
	path2 := filepath.Join(t.TempDir(), "auth.db")
	openClose(t, path2)
	rawExec(t, path2, demoMarkerSchema)
	if _, err := OpenSQLite(path2); !errors.Is(err, ErrDemoDatabase) {
		t.Errorf("an empty marker table: %v", err)
	}
}
