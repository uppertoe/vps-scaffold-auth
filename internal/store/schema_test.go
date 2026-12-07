package store

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// openAltered opens a new database at path, changes it with the statements
// given, closes it and returns its path, so that a test can reopen it as an
// earlier, damaged or later database.
func openAltered(t *testing.T, stmts ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "auth.db")
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	s.Close()
	return path
}

func userVersion(t *testing.T, s *SQLite) int {
	t.Helper()
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// A new database is made at the baseline and marked with its version.
func TestFreshDatabaseIsAtTheBaseline(t *testing.T) {
	s := newTestStore(t)
	if v := userVersion(t, s); v != SchemaVersion {
		t.Fatalf("user_version = %d, want %d", v, SchemaVersion)
	}
	if err := s.checkBaseline(); err != nil {
		t.Fatal(err)
	}
}

// A database an earlier release brought up to date is unmarked: it is marked
// at the baseline, and keeps its rows.
func TestCompleteUnmarkedDatabaseIsMarked(t *testing.T) {
	path := openAltered(t,
		`INSERT INTO groups (name, label, created_at, kind) VALUES ('old', '', 1, 'list')`,
		`PRAGMA user_version = 0`)
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v := userVersion(t, s); v != SchemaVersion {
		t.Fatalf("user_version = %d, want %d", v, SchemaVersion)
	}
	groups, err := s.ListGroups(context.Background())
	if err != nil || len(groups) != 1 || groups[0].Name != "old" || groups[0].Kind != GroupKindList {
		t.Fatalf("groups = %+v, %v", groups, err)
	}
}

// A database that an earlier release has not brought up to date is refused,
// whether it is unmarked or marked at the baseline, and the refusal names
// what is missing and the release to start first. Nothing is changed.
func TestDatabaseMissingPartOfTheBaselineIsRefused(t *testing.T) {
	strip := []string{
		`DROP TABLE role_assignments`,
		`ALTER TABLE groups DROP COLUMN kind`,
		`ALTER TABLE break_glass_codes DROP COLUMN design_id`,
		`ALTER TABLE passkeys DROP COLUMN device`,
	}
	for _, version := range []int{0, SchemaVersion} {
		path := openAltered(t, append(strip, `PRAGMA user_version = `+strconv.Itoa(version))...)
		_, err := OpenSQLite(path)
		if err == nil {
			t.Fatalf("version %d: a database missing part of the baseline was opened", version)
		}
		for _, want := range []string{"table role_assignments", "groups.kind", "break_glass_codes.design_id", "passkeys.device", baselineRelease} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("version %d: the refusal does not name %q: %v", version, want, err)
			}
		}
		s := rawOpen(t, path)
		if v := userVersion(t, s); v != version {
			t.Errorf("version %d: the refused database is now at %d", version, v)
		}
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = 'role_assignments'`).Scan(&n); err != nil || n != 0 {
			t.Errorf("version %d: the refused database was changed: %d, %v", version, n, err)
		}
		s.Close()
	}
}

// A database a later release has written, or one with a version no release
// writes, is refused.
func TestDatabaseFromALaterReleaseIsRefused(t *testing.T) {
	for _, version := range []int{SchemaVersion + 1, 7, -1} {
		path := openAltered(t, `PRAGMA user_version = `+strconv.Itoa(version))
		if _, err := OpenSQLite(path); err == nil || !strings.Contains(err.Error(), "schema version") {
			t.Errorf("version %d: %v, want a refusal", version, err)
		}
	}
}

// A database with no card design is given the Standard design, with the
// values a new database has.
func TestDatabaseWithoutADesignIsGivenTheStandard(t *testing.T) {
	path := openAltered(t, `DELETE FROM card_designs`)
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ds, err := s.ListCardDesigns(context.Background())
	if err != nil || len(ds) != 1 {
		t.Fatalf("designs %+v, %v", ds, err)
	}
	got, want := ds[0], standardDesign()
	if got.Name != want.Name || got.Header != want.Header || got.Accent != want.Accent || got.Stripe != want.Stripe ||
		got.Bar1 != want.Bar1 || got.Bar2 != want.Bar2 || got.Bar3 != want.Bar3 || got.LogoSource != want.LogoSource ||
		got.LogoMode != want.LogoMode || got.Title != want.Title || got.Steps != want.Steps || got.Size != want.Size {
		t.Errorf("design %+v, want %+v", got, want)
	}
}

// rawOpen opens a database without the schema check, to look at a refused one.
func rawOpen(t *testing.T, path string) *SQLite {
	t.Helper()
	s := &SQLite{}
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	s.db = db
	return s
}

// A database from before the expected address form, at schema version 1 or
// unmarked, gains the column at open, keeps its rows and stays at version 1,
// so the release before it still starts on the database.
func TestOldDatabaseGainsTheAddressForm(t *testing.T) {
	for _, version := range []int{0, SchemaVersion} {
		path := openAltered(t,
			`INSERT INTO groups (name, label, created_at, kind, org) VALUES ('rdh', 'RDH Staff', 1, 'domain', 'RDH')`,
			`ALTER TABLE groups DROP COLUMN address_form`,
			`PRAGMA user_version = `+strconv.Itoa(version))
		s, err := OpenSQLite(path)
		if err != nil {
			t.Fatalf("version %d: %v", version, err)
		}
		if v := userVersion(t, s); v != SchemaVersion {
			t.Errorf("version %d: now at %d, want %d", version, v, SchemaVersion)
		}
		ctx := context.Background()
		gs, err := s.ListGroups(ctx)
		if err != nil || len(gs) != 1 || gs[0].Org != "RDH" || gs[0].AddressForm != "" {
			t.Fatalf("version %d: groups = %+v, %v", version, gs, err)
		}
		if ok, err := s.SetGroupAddressForm(ctx, "rdh", "first.last"); !ok || err != nil {
			t.Fatalf("version %d: set = %v, %v", version, ok, err)
		}
		s.Close()

		// Reopening adds nothing twice.
		s, err = OpenSQLite(path)
		if err != nil {
			t.Fatalf("version %d: reopen: %v", version, err)
		}
		gs, _ = s.ListGroups(ctx)
		if gs[0].AddressForm != "first.last" {
			t.Errorf("version %d: form = %q", version, gs[0].AddressForm)
		}
		// An earlier release's insert, which does not name the column, works.
		if _, err := s.db.Exec(`INSERT INTO groups (name, label, created_at) VALUES ('old', '', 2)`); err != nil {
			t.Errorf("version %d: an earlier release's insert: %v", version, err)
		}
		s.Close()
	}
}

// The form is a domain group's alone, and an empty form is stored as NULL.
func TestSetGroupAddressForm(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.CreateGroupOfKind(ctx, "rdh", "", GroupKindDomain); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateGroup(ctx, "relievers", ""); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.SetGroupAddressForm(ctx, "relievers", "first.last"); ok || err != nil {
		t.Errorf("a list: %v, %v", ok, err)
	}
	if ok, err := s.SetGroupAddressForm(ctx, "nobody", "first.last"); ok || err != nil {
		t.Errorf("no group: %v, %v", ok, err)
	}
	s.SetGroupAddressForm(ctx, "rdh", "first.last")
	s.SetGroupAddressForm(ctx, "rdh", "")
	var isNull bool
	if err := s.db.QueryRow(`SELECT address_form IS NULL FROM groups WHERE name = 'rdh'`).Scan(&isNull); err != nil || !isNull {
		t.Errorf("no check stored as NULL = %v, %v", isNull, err)
	}
}

// A database from before passkeys stored their algorithm, at schema version
// 1 or unmarked, gains the column at open, and every passkey already stored
// reads as ES256 (-7), which every one of them is. An earlier release's
// insert, which does not name the column, also stores -7.
func TestOldDatabaseGainsThePasskeyAlgorithm(t *testing.T) {
	for _, version := range []int{0, SchemaVersion} {
		path := openAltered(t,
			`ALTER TABLE passkeys DROP COLUMN alg`,
			`INSERT INTO passkeys (email, credential_id, public_key, user_handle, created_at) VALUES ('a@example.com', x'01', x'02', x'03', 1)`,
			`PRAGMA user_version = `+strconv.Itoa(version))
		s, err := OpenSQLite(path)
		if err != nil {
			t.Fatalf("version %d: %v", version, err)
		}
		if v := userVersion(t, s); v != SchemaVersion {
			t.Errorf("version %d: now at %d, want %d", version, v, SchemaVersion)
		}
		ctx := context.Background()
		p, ok, err := s.PasskeyByCredentialID(ctx, []byte{1})
		if err != nil || !ok || p.Alg != -7 {
			t.Fatalf("version %d: old passkey %+v, %v, %v; want alg -7", version, p, ok, err)
		}
		if _, err := s.db.Exec(`INSERT INTO passkeys (email, credential_id, public_key, user_handle, created_at) VALUES ('a@example.com', x'04', x'02', x'03', 2)`); err != nil {
			t.Fatalf("version %d: an earlier release's insert: %v", version, err)
		}
		if p, _, _ := s.PasskeyByCredentialID(ctx, []byte{4}); p.Alg != -7 {
			t.Errorf("version %d: an earlier release's passkey has alg %d", version, p.Alg)
		}
		s.Close()

		// Reopening adds nothing twice.
		s, err = OpenSQLite(path)
		if err != nil {
			t.Fatalf("version %d: reopen: %v", version, err)
		}
		s.Close()
	}
}
