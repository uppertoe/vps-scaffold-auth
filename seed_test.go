//go:build !demo

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// seedEnv is checkEnv with a seed file, and returns the file's path and the
// database's.
func seedEnv(t *testing.T, body string) (file, db string) {
	t.Helper()
	dir := checkEnv(t)
	file = filepath.Join(dir, "seed.json")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return file, filepath.Join(dir, "auth.db")
}

const mainSeed = `{
  "domain_groups": [{"label": "Example staff", "domains": ["example.com"]}],
  "grants": [{"app": "demo", "role": "user", "kind": "domain", "ref": "example-staff"}]
}`

func seedEnvGetter(allow string) func(string) string {
	return func(k string) string {
		if k == "SEED_ALLOW" {
			return allow
		}
		return os.Getenv(k)
	}
}

// -seed refuses without SEED_ALLOW=lab, before it reads the file or opens
// the database (G80).
func TestSeedGuardrail(t *testing.T) {
	file, db := seedEnv(t, mainSeed)
	for _, allow := range []string{"", "true", "LAB", "lab "} {
		var errOut bytes.Buffer
		if code := runSeed(file, seedEnvGetter(allow), &errOut); code != 1 || !strings.Contains(errOut.String(), "SEED_ALLOW=lab") {
			t.Fatalf("SEED_ALLOW=%q: code %d, %q", allow, code, errOut.String())
		}
		if _, err := os.Stat(db); !os.IsNotExist(err) {
			t.Fatalf("SEED_ALLOW=%q: the database was opened", allow)
		}
	}
}

// -seed refuses while another process holds the database lock, as a serving
// gateway does, and changes nothing.
func TestSeedRefusesWhileLocked(t *testing.T) {
	file, db := seedEnv(t, mainSeed)
	unlock, err := lockDatabase(db)
	if err != nil {
		t.Fatal(err)
	}
	var errOut bytes.Buffer
	code := runSeed(file, seedEnvGetter("lab"), &errOut)
	unlock()
	if code != 1 || !strings.Contains(errOut.String(), "another gateway is already running") {
		t.Fatalf("while locked: code %d, %q", code, errOut.String())
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatal("the database was opened while locked")
	}
}

// With the guardrail met and the lock free, -seed seeds, and a second run
// changes nothing.
func TestSeedRuns(t *testing.T) {
	file, db := seedEnv(t, mainSeed)
	for i := 0; i < 2; i++ {
		var errOut bytes.Buffer
		if code := runSeed(file, seedEnvGetter("lab"), &errOut); code != 0 {
			t.Fatalf("run %d: code %d, %q", i, code, errOut.String())
		}
	}
	st, err := store.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	as, err := st.ListRoleAssignments(context.Background(), "demo")
	if err != nil || len(as) != 1 || as[0].Ref != "example-staff" || as[0].Kind != store.AssignDomainGroup {
		t.Fatalf("assignments: %+v, %v", as, err)
	}
	events, err := st.ListAdminEvents(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The group, its domain and the grant, once each.
	if len(events) != 3 {
		t.Fatalf("%d admin events after two runs, want 3: %+v", len(events), events)
	}
	// The lock is released when the seed ends.
	unlock, err := lockDatabase(db)
	if err != nil {
		t.Fatalf("the lock is still held: %v", err)
	}
	unlock()
}

// A bad file is refused before the database is opened.
func TestSeedBadFile(t *testing.T) {
	file, db := seedEnv(t, `{"lists": [], "groups": []}`)
	var errOut bytes.Buffer
	if code := runSeed(file, seedEnvGetter("lab"), &errOut); code != 1 || !strings.Contains(errOut.String(), `unknown field "groups"`) {
		t.Fatalf("code %d, %q", code, errOut.String())
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatal("the database was opened for a bad file")
	}
}
