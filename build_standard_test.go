//go:build !demo

package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func TestStandardBuildServes(t *testing.T) {
	if config.Build != "standard" || buildIncomplete() != nil {
		t.Fatalf("build %q, incomplete %v", config.Build, buildIncomplete())
	}
}

// -check-config makes the standard build's refusals: a DEMO_ setting, and a
// database a demonstration build marked.
func TestCheckConfigRefusesDemoInTheStandardBuild(t *testing.T) {
	dir := checkEnv(t)
	t.Setenv("DEMO_MODE", "on")
	if code, out := runCheckAll(t); code == 0 || !strings.Contains(out, "DEMO_MODE") {
		t.Errorf("DEMO_MODE: code %d, %q", code, out)
	}
	os.Unsetenv("DEMO_MODE")

	path := filepath.Join(dir, "auth.db")
	st, err := store.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE demo_marker (id INTEGER PRIMARY KEY, created_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if code, out := runCheckAll(t); code == 0 || !strings.Contains(out, "demonstration gateway") {
		t.Errorf("a marked database: code %d, %q", code, out)
	}
}
