package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

const goodManifest = "@contract\t1\ndemo\tuser\tUser\tapp.{$DOMAIN}\n"

// checkDataKey is checkEnv's DATA_ENCRYPTION_KEY; checkOldKey is a key it
// replaced.
const (
	checkDataKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	checkOldKey  = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
)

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
	t.Setenv("NTFY_URL", "https://ntfy.example.com/alerts")
	t.Setenv("SQLITE_PATH", filepath.Join(dir, "auth.db"))
	for _, k := range []string{"GUARD_CONTRACT", "ALLOW_ADMIN_WITHOUT_TOTP", "COOKIE_INSECURE", "NETWORK_RANGES", "SESSION_TTL",
		"MEMBER_READERS_FILE", "GROUP_FEEDS", "DATA_ENCRYPTION_KEY_PREVIOUS", "TOTP_SETUP_CODE", "AUTH_SIGNING_KEY", "AUTH_SIGNING_KEYS_FILE", "OTP_TTL", "NTFY_TOKEN"} {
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
