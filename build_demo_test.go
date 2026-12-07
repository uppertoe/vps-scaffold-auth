//go:build demo

package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

// Until its sign-in, personas and capture transport are in place, a
// demonstration build refuses to serve after its checks.
func TestDemoBuildDoesNotServeYet(t *testing.T) {
	if config.Build != "demo" || buildIncomplete() == nil {
		t.Fatalf("build %q, incomplete %v", config.Build, buildIncomplete())
	}
}

// -check-config makes the demonstration build's refusals: a production
// setting, and a database the demonstration did not make.
func TestCheckConfigRefusesProductionInTheDemoBuild(t *testing.T) {
	dir := checkEnv(t) // a standard environment: ADMIN_EMAILS, SMTP and so on
	if code, out := runCheckAll(t); code == 0 || !strings.Contains(out, "ADMIN_EMAILS") || !strings.Contains(out, "SMTP_HOST") {
		t.Errorf("a standard environment: code %d, %q", code, out)
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "ADMIN_EMAILS", "EMAIL_FROM", "COOKIE_INSECURE", "NETWORK_RANGES", "MEMBER_READERS_FILE", "GROUP_FEEDS",
			"TOTP_SETUP_CODE", "TOTP_ISSUER", "ALLOW_ADMIN_WITHOUT_TOTP", "SEED_ALLOW", "EMAIL_PREVIEW_DIR":
			os.Unsetenv(k)
		}
		for _, p := range []string{"SMTP_", "RESEND_", "MEMBER_READER_TOKEN_", "GROUP_FEED_", "BREAKGLASS_", "TOTP_"} {
			if strings.HasPrefix(k, p) {
				os.Unsetenv(k)
			}
		}
	}
	t.Setenv("DEMO_MODE", "on")
	t.Setenv("DEMO_DOMAIN", "demo.test")
	t.Setenv("DEMO_FRAME_ORIGIN", "https://www.demo.test")
	t.Setenv("AUTH_PUBLIC_URL", "https://auth.demo.test")
	t.Setenv("DOMAIN", "demo.test")
	t.Setenv("EMAIL_BACKEND", "capture")
	t.Setenv("DEMO_PERSONAS_LISTEN", "172.30.0.2:8082")
	t.Setenv("DEMO_PERSONAS_SUBNET", "172.30.0.0/24")
	t.Setenv("DEMO_PERSONAS_TOKEN_HASH", strings.Repeat("ab", 32))
	t.Setenv("DEMO_PERSONA_ROLES_FILE", "/etc/vps-auth/persona-roles.tsv")
	// An unmarked database (a standard gateway's) is refused.
	path := filepath.Join(dir, "auth.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE something (x INTEGER)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if code, out := runCheckAll(t); code == 0 || !strings.Contains(out, "not made by a demonstration gateway") {
		t.Errorf("an unmarked database: code %d, %q", code, out)
	}
}
