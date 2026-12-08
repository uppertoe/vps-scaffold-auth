//go:build demo

package store

import "testing"

// A demonstration database this release has opened must still open under a
// release from before the rename to team. That release's schema runs these
// statements (from main at e9dd6e6) on every start, and its queries name the
// same columns, so the demonstration tables keep their old names on disk.
func TestDemoSchemaOpensUnderTheOldRelease(t *testing.T) {
	s := newTestStore(t)
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS demo_workspaces (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER NOT NULL DEFAULT 0)`,
		`CREATE INDEX IF NOT EXISTS idx_demo_personas_workspace ON demo_personas(workspace)`,
		`CREATE INDEX IF NOT EXISTS idx_demo_handoffs_workspace ON demo_handoffs(workspace)`,
		`INSERT INTO demo_workspaces (id, created_at, expires_at) VALUES ('wold', 1, 2)`,
		`INSERT INTO demo_personas (uid, workspace, key, name, address) VALUES ('pold', 'wold', 'member', 'x', 'old@demo.example.invalid')`,
		`INSERT INTO demo_handoffs (hash, workspace, uid, rd, expires_at) VALUES (x'00', 'wold', 'pold', '/', 2)`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatalf("a release from before the rename could not run %q: %v", q, err)
		}
	}
}
