//go:build !demo

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func init() {
	// Test directories are not mount points.
	restoreguard.RequireMountPoint = false
}

// TestAfterRestoreAndCheckRevocations: -check-revocations holds on a settled
// database, -after-restore marks it, -check-revocations then reports the
// restore pending and exits 1, and once a start has responded it holds again.
func TestAfterRestoreAndCheckRevocations(t *testing.T) {
	dir := checkEnv(t)
	guard := filepath.Join(dir, "guard")
	if err := os.Mkdir(guard, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RESTORE_GUARD_DIR", guard)
	dbPath := filepath.Join(dir, "auth.db")
	start := func() {
		st, err := store.OpenSQLite(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		g := restoreguard.Open(guard, st, time.Now)
		// As main does: the ledger's lines sealed with the gateway's key.
		kr, err := secretbox.NewKeyring(mustHex(t, checkDataKey), nil)
		if err != nil {
			t.Fatal(err)
		}
		g.SetKeyring(kr.Seal, kr.Open)
		v, _, err := g.Check(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		at := time.Time{}
		if v.Restored {
			at = time.Now()
		}
		if err := g.Settle(context.Background(), at); err != nil {
			t.Fatal(err)
		}
	}
	check := func() (int, string) {
		var out, errOut bytes.Buffer
		code := runCheckRevocations(&out, &errOut)
		return code, out.String() + errOut.String()
	}
	start()
	if code, out := check(); code != 0 || !strings.Contains(out, restoreguard.MsgCheckHolds) {
		t.Fatalf("a settled database: %d\n%s", code, out)
	}
	var out, errOut bytes.Buffer
	if code := runAfterRestore(&out, &errOut); code != 0 || !strings.Contains(out.String(), "is marked as restored") {
		t.Fatalf("-after-restore: %d %q %q", code, out.String(), errOut.String())
	}
	if code, out := check(); code != 1 || !strings.Contains(out, restoreguard.ReasonMarked) {
		t.Fatalf("a marked database: %d\n%s", code, out)
	}
	start()
	if code, out := check(); code != 0 || !strings.Contains(out, "last handled a restore") {
		t.Fatalf("after the start: %d\n%s", code, out)
	}
}

// TestTOTPCommandsRecordInTheLedger: -totp-enroll replacing an
// authenticator, and -totp-remove, are recorded outside the backups as the
// admin pages' changes are, named by the replaced secret.
func TestTOTPCommandsRecordInTheLedger(t *testing.T) {
	dir := checkEnv(t)
	guard := filepath.Join(dir, "guard")
	if err := os.Mkdir(guard, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RESTORE_GUARD_DIR", guard)
	st, err := store.OpenSQLite(filepath.Join(dir, "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	kr, err := secretbox.NewKeyring(mustHex(t, checkDataKey), nil)
	if err != nil {
		t.Fatal(err)
	}
	g := restoreguard.Open(guard, st, time.Now)
	g.SetKeyring(kr.Seal, kr.Open)
	g.Check(context.Background())
	if err := g.Settle(context.Background(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	// ledger is the recorded removals, opened with the gateway's key, in a
	// form the checks below can search.
	ledger := func() string {
		entries, bad, err := restoreguard.ReadLedger(guard, kr.Open)
		if err != nil || bad != 0 {
			t.Fatalf("the ledger: %d bad lines, %v", bad, err)
		}
		var out []string
		for _, e := range entries {
			if e.Kind != restoreguard.KindCheckpoint {
				out = append(out, `"`+e.Kind+`" `+strings.Join(e.Args, " "))
			}
		}
		return strings.Join(out, "\n")
	}
	if runTOTPEnroll("admin@example.com") != 0 {
		t.Fatal("the first enrolment failed")
	}
	if l := ledger(); l != "" {
		t.Fatalf("a first authenticator was recorded as a removal: %s", l)
	}
	if runTOTPEnroll("admin@example.com") != 0 || strings.Count(ledger(), `"authenticator"`) != 1 {
		t.Fatalf("the replacement was not recorded: %s", ledger())
	}
	if runTOTPRemove("admin@example.com") != 0 || strings.Count(ledger(), `"authenticator"`) != 2 {
		t.Fatalf("the removal was not recorded: %s", ledger())
	}
	if strings.Contains(ledger(), " s:") {
		t.Errorf("a secret was named by its sealed value, which a re-seal changes: %s", ledger())
	}
}

// TestTOTPCommandsRefuseAnUnusableGuard: with RESTORE_GUARD_DIR set but
// unusable, -totp-remove refuses unless -force-unrecorded is given.
func TestTOTPCommandsRefuseAnUnusableGuard(t *testing.T) {
	dir := checkEnv(t)
	guard := filepath.Join(dir, "guard")
	if err := os.Mkdir(guard, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(guard, "generation"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RESTORE_GUARD_DIR", guard)
	if runTOTPRemove("admin@example.com") == 0 {
		t.Fatal("-totp-remove went ahead with an unusable guard")
	}
	*forceUnrecorded = true
	t.Cleanup(func() { *forceUnrecorded = false })
	if runTOTPRemove("admin@example.com") != 0 {
		t.Fatal("-force-unrecorded did not let -totp-remove go ahead")
	}
}
