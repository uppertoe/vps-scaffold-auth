package store

import (
	"database/sql"
	"fmt"
)

// The workspace was renamed the team (design-docs/teams.md, step 1). A // retired-term-ok
// database an earlier release made holds the tables and columns under their
// old names, so the schema renames them, once, before it makes the tables
// under the new ones (renameWorkspaceToTeam). Nothing in the rows changes.
//
// The old tables and columns are listed here, and only here: the other
// migrations of this package stay as they were, because a database may
// already hold them. Remove this file, and its call in openSchema, with the
// other items of the migration-cleanup in
// design-docs/proposals/admin-simplification.md.

// oldNewTables are the renamed tables, children before parents, which is
// the order a table that no other references can be dropped in.
var oldNewTables = []struct{ old, new string }{
	{"workspace_unused_notices", "team_unused_notices"},
	{"workspace_use", "team_use"},
	{"workspace_choices", "team_choices"},
	{"workspace_roles", "team_roles"},
	{"workspace_members", "team_members"},
	{"workspaces", "teams"},
}

// oldNewColumns are the renamed columns, by the table's new name.
var oldNewColumns = []struct{ table, old, new string }{
	{"team_members", "workspace", "team"},
	{"team_roles", "workspace", "team"},
	{"team_choices", "workspace", "team"},
	{"team_use", "workspace", "team"},
	{"team_unused_notices", "workspace", "team"},
	// The team a session belongs to, for the signed note's team claim.
	{"sessions", "tenant", "team"},
}

// The demonstration build's tables (demo_workspaces, demo_personas and
// demo_handoffs) keep their old names on disk; only their Go names are the
// team's. A demonstration database must still open under a release from
// before the rename, whose schema indexes demo_personas(workspace)
// (TestDemoSchemaOpensUnderTheOldRelease).
//
// oldIndexes are indexes that carried the old name; none remain.
var oldIndexes = []string{}

func hasTable(tx *sql.Tx, name string) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n)
	return n > 0, err
}

func hasColumn(tx *sql.Tx, table, column string) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n)
	return n > 0, err
}

// renameWorkspaceToTeam renames the workspace tables and columns to the
// team's, in the schema's transaction. It does nothing on a database that
// holds none, and on one already renamed.
//
// A release from before the rename, started on a renamed database, makes the
// old tables again, empty (its schema is CREATE TABLE IF NOT EXISTS), and
// ignores the new ones, so that it admits nobody to a team: the safe
// direction. Where both an old table and its new one exist, an old table
// with no rows is dropped and the new one kept. An old table that holds rows
// is a change made while that release ran, which cannot be merged, so the
// database is refused and the person who restores it decides which of the
// two to keep.
func renameWorkspaceToTeam(tx *sql.Tx) error {
	for _, t := range oldNewTables {
		oldHeld, err := hasTable(tx, t.old)
		if err != nil {
			return err
		}
		if !oldHeld {
			continue
		}
		newHeld, err := hasTable(tx, t.new)
		if err != nil {
			return err
		}
		if !newHeld {
			// The names are constants above, never input.
			if _, err := tx.Exec(`ALTER TABLE ` + t.old + ` RENAME TO ` + t.new); err != nil {
				return fmt.Errorf("renaming %s to %s: %w", t.old, t.new, err)
			}
			continue
		}
		var rows int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM ` + t.old).Scan(&rows); err != nil {
			return err
		}
		if rows > 0 {
			return fmt.Errorf("the database holds both %s, with %d rows, and %s: a release from before the rename changed it after a later one did. "+
				"Restore the database from before that release, or empty %s once its rows are no longer wanted", t.old, rows, t.new, t.old)
		}
		if _, err := tx.Exec(`DROP TABLE ` + t.old); err != nil {
			return fmt.Errorf("dropping the empty %s: %w", t.old, err)
		}
	}
	for _, c := range oldNewColumns {
		held, err := hasTable(tx, c.table)
		if err != nil {
			return err
		}
		if !held {
			continue
		}
		hasOld, err := hasColumn(tx, c.table, c.old)
		if err != nil {
			return err
		}
		hasNew, err := hasColumn(tx, c.table, c.new)
		if err != nil {
			return err
		}
		// Both columns means a release from before the rename added the old
		// one again (laterColumns); the new column is the one this release
		// reads, so the old one is left alone.
		if !hasOld || hasNew {
			continue
		}
		if _, err := tx.Exec(`ALTER TABLE ` + c.table + ` RENAME COLUMN ` + c.old + ` TO ` + c.new); err != nil {
			return fmt.Errorf("renaming %s.%s to %s: %w", c.table, c.old, c.new, err)
		}
	}
	for _, i := range oldIndexes {
		if _, err := tx.Exec(`DROP INDEX IF EXISTS ` + i); err != nil {
			return err
		}
	}
	return nil
}
