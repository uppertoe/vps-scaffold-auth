package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// workspaceSchemaBefore is the workspace tables as the release before the
// rename made them, and the sessions column that release added.
const workspaceSchemaBefore = `
CREATE TABLE workspaces (
	app        TEXT NOT NULL,
	id         TEXT NOT NULL,
	name       TEXT NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	retired_at INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (app, id)
);
CREATE TABLE workspace_members (
	app        TEXT NOT NULL,
	workspace  TEXT NOT NULL,
	email      TEXT NOT NULL,
	until      INTEGER NOT NULL DEFAULT 0,
	created_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	PRIMARY KEY (app, workspace, email),
	FOREIGN KEY (app, workspace) REFERENCES workspaces(app, id)
);
CREATE TABLE workspace_roles (
	app        TEXT NOT NULL,
	workspace  TEXT NOT NULL,
	email      TEXT NOT NULL,
	role       TEXT NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	PRIMARY KEY (app, workspace, email, role),
	FOREIGN KEY (app, workspace, email) REFERENCES workspace_members(app, workspace, email) ON DELETE CASCADE
);
CREATE TABLE workspace_choices (
	session_id INTEGER NOT NULL,
	app        TEXT NOT NULL,
	workspace  TEXT NOT NULL,
	PRIMARY KEY (session_id, app),
	FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);
CREATE TABLE workspace_use (
	app       TEXT NOT NULL,
	workspace TEXT NOT NULL,
	email     TEXT NOT NULL,
	last_used INTEGER NOT NULL,
	PRIMARY KEY (app, workspace, email)
);
CREATE TABLE workspace_unused_notices (
	app       TEXT NOT NULL,
	workspace TEXT NOT NULL,
	email     TEXT NOT NULL,
	role      TEXT NOT NULL,
	basis     INTEGER NOT NULL,
	sent_at   INTEGER NOT NULL,
	PRIMARY KEY (app, workspace, email, role, basis)
);`

const workspaceRowsBefore = `
INSERT INTO workspaces (app, id, name, created_by, created_at, retired_at) VALUES
	('ledger', 'north', 'North', 'amy@example.com', 100, 0),
	('ledger', 'old', 'Old', 'amy@example.com', 90, 200);
INSERT INTO workspace_members (app, workspace, email, until, created_by, created_at) VALUES
	('ledger', 'north', 'amy@example.com', 0, 'amy@example.com', 101),
	('ledger', 'north', 'bob@example.com', 5000, 'amy@example.com', 102);
INSERT INTO workspace_roles (app, workspace, email, role, created_by, created_at) VALUES
	('ledger', 'north', 'amy@example.com', 'user', 'amy@example.com', 103),
	('ledger', 'north', 'bob@example.com', 'admin', 'amy@example.com', 104);
INSERT INTO workspace_choices (session_id, app, workspace) VALUES (1, 'ledger', 'north');
INSERT INTO workspace_use (app, workspace, email, last_used) VALUES ('ledger', 'north', 'amy@example.com', 300);
INSERT INTO workspace_unused_notices (app, workspace, email, role, basis, sent_at) VALUES ('ledger', 'north', 'bob@example.com', 'admin', 104, 400);`

// madeBeforeRename makes a database at path as the release before the rename
// left it: the current schema with the team tables replaced by the workspace
// ones, and the sessions column under its old name, then fills the workspace
// tables with rows.
func madeBeforeRename(t *testing.T, path string, rows bool) {
	t.Helper()
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, drop := range []string{"team_unused_notices", "team_use", "team_choices", "team_roles", "team_members", "teams"} {
		if _, err := db.Exec(`DROP TABLE ` + drop); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(workspaceSchemaBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE sessions RENAME COLUMN team TO tenant`); err != nil {
		t.Fatal(err)
	}
	if rows {
		if _, err := db.Exec(workspaceRowsBefore); err != nil {
			t.Fatal(err)
		}
	}
}

func count(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatalf("counting %s: %v", table, err)
	}
	return n
}

// A database made before the rename opens, and every row of the workspace
// tables is in the team tables under the new names, none lost: the teams,
// the members and their ends, the roles, a session's choice, and the access
// review's use and notices. The old tables and the old sessions column are
// gone, and a second open changes nothing.
func TestWorkspaceTablesAreRenamedWithTheirRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.db")
	madeBeforeRename(t, path, true)
	for range 2 {
		s, err := OpenSQLite(path)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		ctx := context.Background()
		teams, err := s.ListTeams(ctx)
		if err != nil || len(teams) != 2 || teams[0].ID != "north" || teams[0].Name != "North" || teams[1].ID != "old" || teams[1].RetiredAt.Unix() != 200 {
			t.Fatalf("teams = %+v, %v", teams, err)
		}
		members, err := s.ListTeamMembers(ctx)
		if err != nil || len(members) != 2 || members[0].Team != "north" || members[1].Email != "bob@example.com" || members[1].Until.Unix() != 5000 {
			t.Fatalf("members = %+v, %v", members, err)
		}
		roles, err := s.ListTeamRoles(ctx)
		if err != nil || len(roles) != 2 || roles[0].Team != "north" || roles[1].Role != "admin" {
			t.Fatalf("roles = %+v, %v", roles, err)
		}
		use, err := s.ListTeamUse(ctx)
		if err != nil || len(use) != 1 || use[TeamUseKey{"ledger", "north", "amy@example.com"}].Unix() != 300 {
			t.Fatalf("use = %v, %v", use, err)
		}
		notices, err := s.ListTeamNotices(ctx)
		if err != nil || len(notices) != 1 || notices[0].Team != "north" || notices[0].SentAt.Unix() != 400 {
			t.Fatalf("notices = %+v, %v", notices, err)
		}
		if n := count(t, s.db, "team_choices"); n != 1 {
			t.Errorf("team_choices holds %d rows, want 1", n)
		}
		var team string
		if err := s.db.QueryRow(`SELECT team FROM team_choices`).Scan(&team); err != nil || team != "north" {
			t.Errorf("the choice is %q, %v, want north", team, err)
		}
		for _, old := range []string{"workspaces", "workspace_members", "workspace_roles", "workspace_choices", "workspace_use", "workspace_unused_notices"} {
			var n int
			s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = ?`, old).Scan(&n)
			if n != 0 {
				t.Errorf("the old table %s is still there", old)
			}
		}
		if ok, _ := hasColumnDB(s.db, "sessions", "tenant"); ok {
			t.Error("sessions still has the column tenant")
		}
		if ok, _ := hasColumnDB(s.db, "sessions", "team"); !ok {
			t.Error("sessions has no column team")
		}
		s.Close()
	}
}

func hasColumnDB(db *sql.DB, table, column string) (bool, error) {
	var n int
	err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n)
	return n > 0, err
}

// A release from before the rename, started on a renamed database, makes the
// old tables again, empty. The next start drops them and keeps the team
// tables; but old tables that hold rows are refused, not merged.
func TestRenamedDatabaseStartedByAnOlderRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.CreateTeam(ctx, Team{App: "ledger", ID: "north", Name: "North", CreatedAt: time.Now()}, ev()); err != nil {
		t.Fatal(err)
	}
	s.Close()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// What the older release's schema and later columns did.
	if _, err := db.Exec(strings.Replace(workspaceSchemaBefore, "CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", -1)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE sessions ADD COLUMN tenant TEXT NOT NULL DEFAULT ''`); err != nil {
		t.Fatal(err)
	}
	s, err = OpenSQLite(path)
	if err != nil {
		t.Fatalf("open after the older release: %v", err)
	}
	if teams, err := s.ListTeams(ctx); err != nil || len(teams) != 1 {
		t.Errorf("teams = %+v, %v, want the one", teams, err)
	}
	s.Close()

	if _, err := db.Exec(workspaceSchemaBefore); err != nil {
		// The tables were dropped by the open above; make them again.
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO workspaces (app, id, name, created_at) VALUES ('ledger', 'east', 'East', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSQLite(path); err == nil || !strings.Contains(err.Error(), "holds both workspaces") {
		t.Errorf("open with rows in both = %v, want a refusal naming workspaces", err)
	}
}
