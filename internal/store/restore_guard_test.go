package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// TestRestoreGuardGainsItsLaterColumns: a database from an earlier build of
// the guard, whose table lacks the incomplete mark's columns, opens and
// gains them.
func TestRestoreGuardGainsItsLaterColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.db")
	st, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"incomplete_since", "incomplete_gen"} {
		if _, err := db.Exec(`ALTER TABLE restore_guard DROP COLUMN ` + c); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	st, err = OpenSQLite(path)
	if err != nil {
		t.Fatalf("a database without the columns did not open: %v", err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.MarkIncomplete(ctx, time.Unix(1_800_000_000, 0), 3); err != nil {
		t.Fatal(err)
	}
	if row, ok, err := st.RestoreGuard(ctx); err != nil || !ok || row.IncompleteGen != 3 {
		t.Fatalf("the guard: %+v %v %v", row, ok, err)
	}
}
