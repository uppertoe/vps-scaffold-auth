package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/assertion"
	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

const goodManifest = "@contract\t1\ndemo\tuser\tUser\tapp.{$DOMAIN}\n"

// checkDataKey is checkEnv's DATA_ENCRYPTION_KEY; checkOldKey is a key it
// replaced.
const (
	checkDataKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	checkOldKey  = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
)

// sealedWith seals plain with a key written in hex.
func sealedWith(t *testing.T, keyHex, plain string) string {
	t.Helper()
	key, _ := hex.DecodeString(keyHex)
	b, err := secretbox.New(key)
	if err != nil {
		t.Fatal(err)
	}
	v, err := b.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// setKeyCheck stores the key check sealed with a key written in hex, as a
// start would.
func setKeyCheck(t *testing.T, st *store.SQLite, keyHex string) {
	t.Helper()
	if err := st.RotateSealed(context.Background(), time.Now(), sealedWith(t, keyHex, "vps-auth key check v1"), nil); err != nil {
		t.Fatal(err)
	}
}

// -check-config opens the key check and the stored secrets with the at-rest
// keys, read-only, and reports what a start would do: a rotation under way,
// a previous key no longer needed, an orphan as a warning, and, as a
// problem, a key check that opens with neither key, a database without one
// whose secrets no key opens, or a previous key equal to the current one.
// Nothing reported carries a key or a value.
func TestCheckConfigReportsTheKeyRotation(t *testing.T) {
	dir := checkEnv(t)
	db := filepath.Join(dir, "auth.db")
	st, err := store.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := st.SetTOTPSecret(ctx, "admin@example.com", sealedWith(t, checkOldKey, "JBSWY3DPEHPK3PXP")); err != nil {
		t.Fatal(err)
	}
	if err := st.SetTOTPSecret(ctx, "second@example.com", sealedWith(t, checkDataKey, "JBSWY3DPEHPK3PXP")); err != nil {
		t.Fatal(err)
	}
	setKeyCheck(t, st, checkOldKey)
	st.Close()
	before := dirState(t, dir)

	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", checkOldKey)
	code, out, errOut := runCheck(t)
	if code != 0 || !strings.Contains(out, "The key check opens with DATA_ENCRYPTION_KEY_PREVIOUS, so a rotation is under way. 1 stored secrets open with DATA_ENCRYPTION_KEY. 1 (1 in totp_secrets.secret) open only with DATA_ENCRYPTION_KEY_PREVIOUS, and the next start seals them again with DATA_ENCRYPTION_KEY.") {
		t.Errorf("mid-rotation: code %d, stdout %q, stderr %q", code, out, errOut)
	}
	for name, c := range map[string]struct{ previous, want string }{
		"without the previous key": {"", "problem: stored secrets: the key check does not open with DATA_ENCRYPTION_KEY"},
		"a wrong previous key":     {strings.Repeat("cd", 32), "problem: stored secrets: the key check opens with neither DATA_ENCRYPTION_KEY nor DATA_ENCRYPTION_KEY_PREVIOUS"},
		"the same key twice":       {checkDataKey, "DATA_ENCRYPTION_KEY_PREVIOUS is the same as DATA_ENCRYPTION_KEY"},
	} {
		t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", c.previous)
		code, out, errOut := runCheck(t)
		if code != 1 || !strings.Contains(errOut, c.want) {
			t.Errorf("%s: code %d, stdout %q, stderr %q", name, code, out, errOut)
		}
		for _, s := range []string{checkOldKey, checkDataKey, "JBSWY3DP", "v1:"} {
			if strings.Contains(out+errOut, s) {
				t.Errorf("%s: the check printed key material or a secret: %q %q", name, out, errOut)
			}
		}
	}
	if after := dirState(t, dir); after != before {
		t.Fatalf("the check changed the directory:\nbefore:\n%s\nafter:\n%s", before, after)
	}

	// After the rotation: the key check and both secrets under the current
	// key, and one orphan.
	st, err = store.OpenSQLite(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTOTPSecret(ctx, "admin@example.com", sealedWith(t, checkDataKey, "JBSWY3DPEHPK3PXP")); err != nil {
		t.Fatal(err)
	}
	if err := st.SetTOTPSecret(ctx, "orphan@example.com", sealedWith(t, strings.Repeat("ef", 32), "JBSWY3DPEHPK3PXP")); err != nil {
		t.Fatal(err)
	}
	setKeyCheck(t, st, checkDataKey)
	st.Close()
	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", checkOldKey)
	if code, out, errOut := runCheck(t); code != 0 || !strings.Contains(out, "The key check opens with DATA_ENCRYPTION_KEY. 2 stored secrets open with DATA_ENCRYPTION_KEY. No stored secret needs DATA_ENCRYPTION_KEY_PREVIOUS, so it can be removed.") ||
		!strings.Contains(errOut, "warning: 1 sealed values (1 in totp_secrets.secret) open with neither DATA_ENCRYPTION_KEY nor DATA_ENCRYPTION_KEY_PREVIOUS; they were left as they are") {
		t.Errorf("after the rotation: code %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// A database without a key check, from before the release that adds it:
// the check says the next start makes one, unless secrets are stored and
// not one opens with the keys, which a start refuses.
func TestCheckConfigKeyCheckBootstrap(t *testing.T) {
	dir := checkEnv(t)
	st, err := store.OpenSQLite(filepath.Join(dir, "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTOTPSecret(context.Background(), "admin@example.com", sealedWith(t, checkDataKey, "JBSWY3DPEHPK3PXP")); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if code, out, errOut := runCheck(t); code != 0 || !strings.Contains(out, "There is no key check yet; the next start makes one with DATA_ENCRYPTION_KEY. 1 stored secrets open with DATA_ENCRYPTION_KEY.") {
		t.Errorf("the right key: code %d, stdout %q, stderr %q", code, out, errOut)
	}
	t.Setenv("DATA_ENCRYPTION_KEY", strings.Repeat("ab", 32))
	if code, out, errOut := runCheck(t); code != 1 || !strings.Contains(errOut, "problem: stored secrets: there is no key check yet, and none of the 1 sealed values (1 in totp_secrets.secret) opens with DATA_ENCRYPTION_KEY, so the key is wrong") {
		t.Errorf("the wrong key: code %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// checkEnv sets a configuration that starts, with its manifest and database
// path in a fresh directory, and returns that directory.
func checkEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	manifest := filepath.Join(dir, "app-roles.tsv")
	if err := os.WriteFile(manifest, []byte(goodManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTH_PUBLIC_URL", "https://auth.example.com")
	t.Setenv("DOMAIN", "example.com")
	t.Setenv("ADMIN_EMAILS", "admin@example.com")
	t.Setenv("APP_ROLES_FILE", manifest)
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("DATA_ENCRYPTION_KEY", checkDataKey)
	t.Setenv("EMAIL_BACKEND", "smtp")
	t.Setenv("SMTP_HOST", "smtp.invalid")
	t.Setenv("EMAIL_FROM", "auth@example.com")
	t.Setenv("TOTP_ENABLED", "true")
	t.Setenv("SQLITE_PATH", filepath.Join(dir, "auth.db"))
	for _, k := range []string{"GUARD_CONTRACT", "ALLOW_ADMIN_WITHOUT_TOTP", "COOKIE_INSECURE", "NETWORK_RANGES", "SESSION_TTL",
		"MEMBER_READERS_FILE", "GROUP_FEEDS", "DATA_ENCRYPTION_KEY_PREVIOUS", "TOTP_SETUP_CODE", "AUTH_SIGNING_KEY", "AUTH_SIGNING_KEYS_FILE", "OTP_TTL"} {
		t.Setenv(k, "")
	}
	return dir
}

func runCheck(t *testing.T) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runCheckConfig(&out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCheckConfigGood(t *testing.T) {
	checkEnv(t)
	code, out, errOut := runCheck(t)
	if code != 0 || !strings.HasSuffix(out, "configuration OK\n") {
		t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
	}
	if errOut != "" {
		t.Errorf("a good configuration printed to stderr: %q", errOut)
	}
	// Ten minutes, what every live gateway sets, stays valid.
	t.Setenv("OTP_TTL", "10m")
	if code, out, errOut := runCheck(t); code != 0 {
		t.Errorf("OTP_TTL=10m: code %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// Under GUARD_CONTRACT=warn, the default in this release, a manifest without
// a guard contract passes the check with a warning that says what to copy.
func TestCheckConfigWarnsOfAMissingGuardContract(t *testing.T) {
	dir := checkEnv(t)
	writeManifest(t, dir, "demo\tuser\tUser\tapp.{$DOMAIN}\n")
	code, out, errOut := runCheck(t)
	if code != 0 || !strings.HasSuffix(out, "configuration OK\n") ||
		!strings.Contains(errOut, "warning: guard contract: the manifest declares no guard contract and this gateway needs 1; copy deploy/auth.caddy") ||
		!strings.Contains(errOut, "under GUARD_CONTRACT=enforce this check fails") {
		t.Errorf("code %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// RFC 8037's example key (appendix A), its line in a published key set, and
// the line of another key.
const (
	testSigningSeed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	testSigningLine = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k 11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	otherKeyLine    = "sShGOv8-Klm8PgzwcU0TpOXGju3K4lIvPeWNA-zCXsU L-zsksBghqoh95ey72LNt5-Ux5FMg3pVJSYbzAf0HQY"
)

// The signing key is optional: without it the check passes and says that no
// assertion is sent; with it and a published set that lists it, the check
// passes and says nothing about it.
func TestCheckConfigSigningKey(t *testing.T) {
	dir := checkEnv(t)
	code, out, errOut := runCheck(t)
	if code != 0 || !strings.Contains(out, "AUTH_SIGNING_KEY is not set, so the gateway sends the apps no signed identity assertion") {
		t.Errorf("without a key: code %d, stdout %q, stderr %q", code, out, errOut)
	}
	pub := filepath.Join(dir, "signing-keys.pub")
	if err := os.WriteFile(pub, []byte(otherKeyLine+"\n"+testSigningLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTH_SIGNING_KEY", testSigningSeed)
	t.Setenv("AUTH_SIGNING_KEYS_FILE", pub)
	code, out, errOut = runCheck(t)
	if code != 0 || strings.Contains(out, "AUTH_SIGNING_KEY") || errOut != "" {
		t.Errorf("with a published key: code %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// -gen-signing-key prints a seed and the line of its public key, which
// -check-config then accepts together.
func TestGenSigningKey(t *testing.T) {
	var b bytes.Buffer
	if code := runGenSigningKey(&b); code != 0 {
		t.Fatalf("exit %d", code)
	}
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != 2 || len(lines[0]) != 64 || len(strings.Fields(lines[1])) != 2 {
		t.Fatalf("output %q, want a 64-character seed and a kid and key", b.String())
	}
	dir := checkEnv(t)
	pub := filepath.Join(dir, "signing-keys.pub")
	if err := os.WriteFile(pub, []byte(lines[1]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTH_SIGNING_KEY", lines[0])
	t.Setenv("AUTH_SIGNING_KEYS_FILE", pub)
	if code, out, errOut := runCheck(t); code != 0 {
		t.Errorf("the generated pair: code %d, stdout %q, stderr %q", code, out, errOut)
	}
}

func TestCheckConfigBad(t *testing.T) {
	cases := []struct {
		name string
		set  func(t *testing.T, dir string)
		want []string
	}{
		{"bad duration", func(t *testing.T, _ string) { t.Setenv("SESSION_TTL", "two hours") },
			[]string{"problem: config: SESSION_TTL"}},
		{"bad network range", func(t *testing.T, _ string) { t.Setenv("NETWORK_RANGES", "ward=10.0.0.0/33") },
			[]string{"problem: config: NETWORK_RANGES", `"10.0.0.0/33"`}},
		{"no at-rest key", func(t *testing.T, _ string) { t.Setenv("DATA_ENCRYPTION_KEY", "") },
			[]string{"problem: config: DATA_ENCRYPTION_KEY is required", "openssl rand -hex 32"}},
		{"admins without TOTP", func(t *testing.T, _ string) { t.Setenv("TOTP_ENABLED", "false") },
			[]string{"problem: config: TOTP_ENABLED is off"}},
		{"an issuer that would change the authenticator link", func(t *testing.T, _ string) { t.Setenv("TOTP_ISSUER", "a&secret=EVIL") },
			[]string{"problem: config: TOTP_ISSUER must not contain"}},
		{"manifest line skipped", func(t *testing.T, dir string) {
			writeManifest(t, dir, goodManifest+"demo\tadmin\tAdministrator\n")
		}, []string{"problem: APP_ROLES_FILE: the gateway would skip this: app roles: line 3: want 4 tab-separated fields, got 3"}},
		{"manifest declares no app", func(t *testing.T, dir string) {
			writeManifest(t, dir, "demo\tadmin\tAdministrator\tapp.{$DOMAIN}\n")
		}, []string{`declares no "user" role`, "problem: server: APP_ROLES_FILE:", "declares no app"}},
		{"manifest is a directory", func(t *testing.T, dir string) {
			d := filepath.Join(dir, "missing-mount")
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("APP_ROLES_FILE", d)
		}, []string{"problem: server: APP_ROLES_FILE:"}},
		{"manifest gives an app the auth host", func(t *testing.T, dir string) {
			writeManifest(t, dir, "demo\tuser\tUser\tauth.{$DOMAIN}\n")
		}, []string{"problem: server: APP_ROLES_FILE: app \"demo\" names the auth host"}},
		{"signing key not in the published set", func(t *testing.T, dir string) {
			pub := filepath.Join(dir, "signing-keys.pub")
			if err := os.WriteFile(pub, []byte(otherKeyLine+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("AUTH_SIGNING_KEY", testSigningSeed)
			t.Setenv("AUTH_SIGNING_KEYS_FILE", pub)
		}, []string{"problem: server: AUTH_SIGNING_KEYS_FILE", "does not list the public half of AUTH_SIGNING_KEY", testSigningLine}},
		{"a published set without a signing key", func(t *testing.T, dir string) {
			pub := filepath.Join(dir, "signing-keys.pub")
			if err := os.WriteFile(pub, []byte(testSigningLine+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("AUTH_SIGNING_KEYS_FILE", pub)
		}, []string{"problem: server: AUTH_SIGNING_KEYS_FILE is set but AUTH_SIGNING_KEY is empty", "remove AUTH_SIGNING_KEYS_FILE"}},
		{"a code that lives longer than ten minutes", func(t *testing.T, _ string) { t.Setenv("OTP_TTL", "11m") },
			[]string{"problem: config: OTP_TTL must be at most 10m0s (got 11m0s)"}},
		{"a setup code of digits under 128 bits", func(t *testing.T, _ string) {
			t.Setenv("TOTP_SETUP_CODE", "31415926535897932384626433832795")
		}, []string{"problem: config: TOTP_SETUP_CODE must be at least 39 characters (got 32)"}},
		{"signing key not hex", func(t *testing.T, _ string) { t.Setenv("AUTH_SIGNING_KEY", "not-a-key") },
			[]string{"problem: config: AUTH_SIGNING_KEY must be written in hex", "-gen-signing-key"}},
		{"no guard contract under enforce", func(t *testing.T, dir string) {
			writeManifest(t, dir, "demo\tuser\tUser\tapp.{$DOMAIN}\n")
			t.Setenv("GUARD_CONTRACT", "enforce")
		}, []string{"problem: server: guard contract: the manifest declares no guard contract and this gateway needs 1", "(GUARD_CONTRACT=enforce)"}},
		{"database from a later release", func(t *testing.T, dir string) {
			setUserVersion(t, filepath.Join(dir, "auth.db"), store.SchemaVersion+1)
		}, []string{"problem: store: the database is at schema version"}},
		// config.Load stops at its first problem; the manifest is still read.
		{"config and manifest together", func(t *testing.T, dir string) {
			t.Setenv("SESSION_TTL", "soon")
			writeManifest(t, dir, goodManifest+"bad line\n")
		}, []string{"problem: config: SESSION_TTL", "line 3: want 4", "2 problems"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := checkEnv(t)
			c.set(t, dir)
			code, out, errOut := runCheck(t)
			if code == 0 {
				t.Fatalf("exit 0; stdout %q, stderr %q", out, errOut)
			}
			if strings.Contains(out, "configuration OK") {
				t.Errorf("stdout says OK: %q", out)
			}
			for _, w := range c.want {
				if !strings.Contains(errOut, w) {
					t.Errorf("stderr lacks %q:\n%s", w, errOut)
				}
			}
		})
	}
}

func writeManifest(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "app-roles.tsv"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// setUserVersion makes a database as a start would, then marks it with
// another schema version, as a later release would have.
func setUserVersion(t *testing.T, path string, v int) {
	t.Helper()
	st, err := store.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", v)); err != nil {
		t.Fatal(err)
	}
}

// dirState is each file in dir with its size, mode, time and contents.
func dirState(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		line := e.Name() + " " + info.Mode().String() + " " + info.ModTime().String()
		if !e.IsDir() {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			line += fmt.Sprintf(" %x", sha256.Sum256(b))
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// -check-config makes no database, lock file or journal where there is
// none, and changes nothing in a database that is there.
func TestCheckConfigLeavesDatabaseAlone(t *testing.T) {
	t.Run("no database", func(t *testing.T) {
		dir := checkEnv(t)
		before := dirState(t, dir)
		code, out, errOut := runCheck(t)
		if code != 0 {
			t.Fatalf("code %d: %s", code, errOut)
		}
		if !strings.Contains(out, "schema was not checked: there is no database") {
			t.Errorf("stdout does not say the schema was skipped: %q", out)
		}
		if after := dirState(t, dir); after != before {
			t.Fatalf("the directory changed:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})
	t.Run("a stopped gateway's database", func(t *testing.T) {
		dir := checkEnv(t)
		db := filepath.Join(dir, "auth.db")
		st, err := store.OpenSQLite(db)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetTOTPSecret(context.Background(), "admin@example.com", sealedWith(t, checkDataKey, "JBSWY3DPEHPK3PXP")); err != nil {
			t.Fatal(err)
		}
		st.Close()
		before := dirState(t, dir)
		code, out, errOut := runCheck(t)
		if code != 0 || strings.Contains(out, "not checked") {
			t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
		}
		if after := dirState(t, dir); after != before {
			t.Fatalf("the directory changed:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})
	// While the gateway runs, the check neither needs nor takes the lock,
	// and leaves the database file as it was.
	t.Run("a running gateway's database", func(t *testing.T) {
		dir := checkEnv(t)
		db := filepath.Join(dir, "auth.db")
		unlock, err := lockDatabase(db)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		st, err := store.OpenSQLite(db)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		info, err := os.Stat(db)
		if err != nil {
			t.Fatal(err)
		}
		contents, err := os.ReadFile(db)
		if err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runCheck(t)
		if code != 0 || strings.Contains(out, "not checked") {
			t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
		}
		after, err := os.Stat(db)
		if err != nil {
			t.Fatal(err)
		}
		now, _ := os.ReadFile(db)
		if !after.ModTime().Equal(info.ModTime()) || !bytes.Equal(now, contents) {
			t.Fatal("the check changed the database file")
		}
	})
}

// When the new key opens none of the stored secrets, as at the start of a
// rotation, -check-config says that the next start re-seals every one of
// them under it, so that a mistyped key is seen. It is a warning, never a
// problem.
func TestCheckConfigWarnsOfANewKeyThatOpensNothing(t *testing.T) {
	dir := checkEnv(t)
	st, err := store.OpenSQLite(filepath.Join(dir, "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetTOTPSecret(context.Background(), "admin@example.com", sealedWith(t, checkOldKey, "JBSWY3DPEHPK3PXP")); err != nil {
		t.Fatal(err)
	}
	st.Close()
	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", checkOldKey)
	code, out, errOut := runCheck(t)
	if code != 0 || !strings.Contains(errOut, "warning: this start will re-seal 1 values under a DATA_ENCRYPTION_KEY that opens none of them today") {
		t.Errorf("code %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// A LISTEN_ADDR on the members endpoint's port is a warning, not a problem:
// the gateway starts without the members listener, as it would at a start.
func TestCheckConfigWarnsAboutTheMembersPort(t *testing.T) {
	dir := checkEnv(t)
	readers := filepath.Join(dir, "member-readers.tsv")
	if err := os.WriteFile(readers, []byte("teaching\tconsultants\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MEMBER_READERS_FILE", readers)
	t.Setenv("MEMBER_READER_TOKEN_TEACHING", "abcdef0123456789abcdef0123456789")
	t.Setenv("LISTEN_ADDR", ":8081")
	code, out, errOut := runCheck(t)
	if code != 0 || !strings.HasSuffix(out, "configuration OK\n") || !strings.Contains(errOut, "warning: ERROR members endpoint: LISTEN_ADDR uses the members endpoint's port") {
		t.Fatalf("code %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// -gen-signing-key-ml-dsa-87 prints a seed and the line of its public key,
// which -check-config then accepts together and reports. The check refuses
// the key without its published file, and the file without the key, as a
// start would.
func TestCheckConfigMLDSASigningKey(t *testing.T) {
	var b, e bytes.Buffer
	if code := runGenSigningKeyMLDSA87(&b, &e); code != 0 {
		t.Fatalf("exit %d: %s", code, e.String())
	}
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != 2 || len(lines[0]) != 64 || len(strings.Fields(lines[1])) != 2 || len(lines[1]) != 3500 {
		t.Fatalf("output %q, want a 64-character seed and a 3,500-character key line", b.String())
	}
	dir := checkEnv(t)
	pub := filepath.Join(dir, "signing-keys-ml-dsa-87.pub")
	if err := os.WriteFile(pub, []byte(lines[1]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The checkEnv manifest declares guard contract 1, which the ML-DSA-87
	// key refuses; the rest of the test runs with 2.
	t.Setenv("AUTH_SIGNING_KEY_ML_DSA_87", lines[0])
	t.Setenv("AUTH_SIGNING_KEYS_FILE_ML_DSA_87", pub)
	if code, out, errOut := runCheck(t); code == 0 || !strings.Contains(errOut, "declares guard contract 1, and the ML-DSA-87 assertion needs 2") || strings.Contains(out, "also sends the apps the ML-DSA-87") {
		t.Errorf("guard contract 1: code %d, stdout %q, stderr %q", code, out, errOut)
	}
	v2 := filepath.Join(dir, "app-roles-v2.tsv")
	if err := os.WriteFile(v2, []byte(strings.Replace(goodManifest, "@contract\t1", "@contract\t2", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APP_ROLES_FILE", v2)
	t.Setenv("AUTH_SIGNING_KEYS_FILE_ML_DSA_87", "")

	t.Setenv("AUTH_SIGNING_KEY_ML_DSA_87", lines[0])
	code, out, errOut := runCheck(t)
	if code == 0 || !strings.Contains(errOut, "AUTH_SIGNING_KEYS_FILE_ML_DSA_87 is not") || strings.Contains(errOut, lines[0]) {
		t.Errorf("a key without its file: code %d, stderr %q", code, errOut)
	}
	if strings.Contains(out, "so the gateway also sends the apps the ML-DSA-87 assertion") {
		t.Errorf("a key without its file: stdout says the gateway signs: %q", out)
	}
	other, _, err := assertion.GenerateMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTH_SIGNING_KEYS_FILE_ML_DSA_87", pub)
	t.Setenv("AUTH_SIGNING_KEY_ML_DSA_87", other)
	code, out, errOut = runCheck(t)
	if code == 0 || !strings.Contains(errOut, "does not list") || strings.Contains(out, "so the gateway also sends the apps the ML-DSA-87 assertion") {
		t.Errorf("a key its file does not list: code %d, stdout %q, stderr %q", code, out, errOut)
	}

	t.Setenv("AUTH_SIGNING_KEY_ML_DSA_87", lines[0])
	code, out, errOut = runCheck(t)
	if code != 0 || !strings.Contains(out, "AUTH_SIGNING_KEY_ML_DSA_87 is set, and "+pub+" lists its key") || errOut != "" {
		t.Errorf("the generated pair: code %d, stdout %q, stderr %q", code, out, errOut)
	}

	t.Setenv("AUTH_SIGNING_KEY_ML_DSA_87", "")
	code, _, errOut = runCheck(t)
	if code == 0 || !strings.Contains(errOut, "AUTH_SIGNING_KEYS_FILE_ML_DSA_87 is set but AUTH_SIGNING_KEY_ML_DSA_87 is empty") {
		t.Errorf("a file without its key: code %d, stderr %q", code, errOut)
	}

	t.Setenv("AUTH_SIGNING_KEYS_FILE_ML_DSA_87", "")
	t.Setenv("AUTH_SIGNING_KEY", testSigningSeed)
	t.Setenv("AUTH_SIGNING_KEY_ML_DSA_87", testSigningSeed)
	code, _, errOut = runCheck(t)
	if code == 0 || !strings.Contains(errOut, "AUTH_SIGNING_KEY_ML_DSA_87 is the same as AUTH_SIGNING_KEY") {
		t.Errorf("one seed for both: code %d, stderr %q", code, errOut)
	}
}
