package store

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// SchemaVersion is the PRAGMA user_version of a database at this release's
// schema. Version 1 is the baseline: every table and column the releases up
// to baselineRelease added, made in one step.
const SchemaVersion = 1

// baselineRelease names the last release that brought an older database up
// to the baseline. A database without every table and column of the baseline
// is refused, and the refusal names this release.
const baselineRelease = "ghcr.io/uppertoe/vps-scaffold-auth:sha-eb8fe04"

// baselineSchema makes every table and index of schema 1. Every statement is
// IF NOT EXISTS. Columns no release reads any more (target_group, the ov_
// columns, most of pdf_branding) are kept, so that an earlier release can
// still be started on the database.
const baselineSchema = coreSchema + cardDesignSchema + invitationSchema + sessionSchema

// openSchema checks the database's schema version and brings a new database
// to the baseline:
//
//   - version 0 with no tables: the baseline is made and the version set to
//     1, in one transaction;
//   - version 0 with tables, as every release before the baseline left its
//     database: the version is set to 1 if every table and column of the
//     baseline is present, and the database is refused otherwise;
//   - version 1: the tables and columns are checked, and a database missing
//     any is refused;
//   - any other version, which a later release wrote: the database is
//     refused.
//
// Each accepted database is given the Standard design if it has no card
// design.
func (s *SQLite) openSchema() error {
	v, err := s.checkVersion()
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if v == 0 {
		var tables int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`).Scan(&tables); err != nil {
			return err
		}
		s.created = tables == 0
		// On a database at the baseline this adds nothing but a missing index.
		if _, err := tx.Exec(baselineSchema); err != nil {
			return err
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, SchemaVersion)); err != nil {
			return err
		}
	}
	// The workspace tables and columns of an earlier release, renamed to the
	// team's before the schema below makes any (team_migration.go).
	if err := renameWorkspaceToTeam(tx); err != nil {
		return err
	}
	// Tables added after the baseline, made at every open (totpSetupSchema).
	if _, err := tx.Exec(totpSetupSchema + endedSessionSchema + wrongCodeDaySchema + resealSchema + keyCheckSchema + newBrowserSchema + accessReviewSchema + scanLogoSchema + restoreGuardSchema + teamSchema); err != nil {
		return err
	}
	// Columns added after the baseline, added at every open when missing.
	if err := addLaterColumns(tx); err != nil {
		return err
	}
	// A demonstration build marks its database; the standard build writes
	// nothing here.
	if err := markDemo(tx); err != nil {
		return err
	}
	if err := seedDesign(tx); err != nil {
		return err
	}
	if beforeSchemaCommit != nil {
		if err := beforeSchemaCommit(); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// checkVersion makes openSchema's refusals, reading and never writing: a
// database at a version this release does not know, or one that has tables
// but lacks a table or column of the baseline. It returns the version.
func (s *SQLite) checkVersion() (int, error) {
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return 0, err
	}
	if v != 0 && v != SchemaVersion {
		return v, fmt.Errorf("the database is at schema version %d, and this release knows only version %d. "+
			"Start the release that wrote it, or a later one, on this database", v, SchemaVersion)
	}
	var tables int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`).Scan(&tables); err != nil {
		return v, err
	}
	// A demonstration database and a standard one are refused by the other
	// build, before anything else is said about them (demo_marker.go).
	if err := checkDemoMarker(s.db, tables == 0); err != nil {
		return v, err
	}
	if v == SchemaVersion || tables > 0 {
		if err := s.checkBaseline(); err != nil {
			return v, err
		}
	}
	return v, nil
}

// CheckSchema opens the database at path read-only and makes the refusals
// OpenSQLite would make on it (checkVersion), for -check-config. It never
// writes the database file and creates no file beside it; a missing database
// is reported as an error satisfying errors.Is(err, fs.ErrNotExist).
//
// A gateway that has stopped leaves no write-ahead log, and the database is
// opened immutable, so that SQLite makes no -wal or -shm file for the read.
// While a gateway runs, or after one crashed, the log is there and holds
// writes the database file does not yet have, so the database is opened
// read-only through it as any other reader would.
func CheckSchema(path string) error {
	db, err := openReadOnly(path)
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = (&SQLite{db: db}).checkVersion()
	return err
}

// laterColumns are the columns added after the baseline. Like
// totpSetupSchema, each is added at every open when it is missing, so a
// database at schema version 1 gains it without a new version, and a release
// from before it, started on the same database, ignores it (checkBaseline
// compares only the baseline's names, and no query reads a table with *).
// Rolling back by pin therefore still works. A version 2 would not: every
// release since the baseline refuses a database at any version but 0 and 1.
//
// A later column must be nullable or have a constant default, so that an
// earlier release's INSERT, which does not name it, still succeeds.
var laterColumns = []struct{ table, column, def string }{
	// A domain group's expected address form (address_form.go in the
	// server); NULL for no check.
	{"groups", "address_form", "TEXT"},
	// The time step of the last authenticator code accepted for the
	// secret (UseTOTPStep); 0 for none.
	{"totp_secrets", "last_step", "INTEGER NOT NULL DEFAULT 0"},
	// A passkey's COSE algorithm (the passkey package's algorithm policy).
	// Every passkey stored before the column was added is ES256, -7, the
	// only algorithm the gateway has ever registered.
	{"passkeys", "alg", "INTEGER NOT NULL DEFAULT -7"},
	// The restore guard's mark of an incomplete record (restore_guard.go),
	// which earlier builds of the guard's table lack.
	{"restore_guard", "incomplete_since", "INTEGER NOT NULL DEFAULT 0"},
	{"restore_guard", "incomplete_gen", "INTEGER NOT NULL DEFAULT 0"},
	// The team a session belongs to, for the signed note's team
	// claim; '' for none. Only a demonstration build's sign-in writes one,
	// and the standard build refuses a session that has one
	// (loadSessions in the server).
	{"sessions", "team", "TEXT NOT NULL DEFAULT ''"},
}

// addLaterColumns adds each of laterColumns that the database lacks.
func addLaterColumns(tx *sql.Tx) error {
	for _, c := range laterColumns {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		// The names and definition are constants above, never input.
		if _, err := tx.Exec(`ALTER TABLE ` + c.table + ` ADD COLUMN ` + c.column + ` ` + c.def); err != nil {
			return fmt.Errorf("adding %s.%s: %w", c.table, c.column, err)
		}
	}
	return nil
}

// beforeSchemaCommit, when a test sets it, runs just before the schema's
// transaction commits; an error stands for a crash at that point.
var beforeSchemaCommit func() error

// checkBaseline refuses a database that lacks a table or column of the
// baseline. Only names are compared: a database made before the baseline has
// each column with the definition its release gave it, and extra tables or
// columns that no release reads are left alone.
func (s *SQLite) checkBaseline() error {
	want, err := baselineColumns()
	if err != nil {
		return err
	}
	var missing []string
	for _, table := range sortedKeys(want) {
		have, err := tableColumns(s.db, table)
		if err != nil {
			return err
		}
		if len(have) == 0 {
			missing = append(missing, "table "+table)
			continue
		}
		for _, col := range want[table] {
			if !have[col] {
				missing = append(missing, table+"."+col)
			}
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("the database lacks %s, which schema version %d needs. "+
		"Start %s on this database once to bring it up to date, then start this release",
		strings.Join(missing, ", "), SchemaVersion, baselineRelease)
}

// baselineColumns makes the baseline in a scratch database in memory and
// returns each table's columns, in order.
func baselineColumns() (map[string][]string, error) {
	mem, err := sql.Open("sqlite", "file::memory:?_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	defer mem.Close()
	mem.SetMaxOpenConns(1)
	if _, err := mem.Exec(baselineSchema); err != nil {
		return nil, err
	}
	rows, err := mem.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return nil, err
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, err
		}
		tables = append(tables, name)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, t := range tables {
		cols, err := columnNames(mem, t)
		if err != nil {
			return nil, err
		}
		out[t] = cols
	}
	return out, nil
}

// tableColumns returns the set of a table's column names, empty when the
// table does not exist.
func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	cols, err := columnNames(db, table)
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(cols))
	for _, c := range cols {
		set[c] = true
	}
	return set, nil
}

func columnNames(db *sql.DB, table string) ([]string, error) {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?) ORDER BY cid`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		cols = append(cols, name)
	}
	return cols, rows.Err()
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
