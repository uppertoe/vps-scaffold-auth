//go:build demo

package main

import (
	"context"
	"database/sql"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/server"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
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

// P14: Caddy's container cannot reach the personas listener. This runs from
// the demonstration end-to-end stack, which the next step brings; until
// then it is skipped, and the gateway does not serve.
func TestCaddyCannotReachThePersonasListener(t *testing.T) {
	if caddyCheckPending {
		t.Skip("P14 runs in the demonstration end-to-end stack of the next step (the sign-in pages and the capture transport)")
	}
	t.Fatal("caddyCheckPending is off, but the end-to-end check is not wired here; run it from e2e")
}

// The gateway may not serve while the check that Caddy cannot reach the
// personas listener is still pending.
func TestServingWaitsForTheCaddyCheck(t *testing.T) {
	if caddyCheckPending && buildIncomplete() == nil {
		t.Fatal("buildIncomplete lets the demonstration gateway serve before P14 passes")
	}
}

// startDemo opens the personas listener at its one address and returns the
// public listener refusing connections that arrive on that address.
func TestStartDemoSplitsTheListeners(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg := &config.Config{
		PublicURL: "https://auth.demo.test", Domain: "demo.test", CookieDomain: "demo.test",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"), SessionTTL: time.Hour, SessionRenew: time.Minute,
		SessionRememberTTL: time.Hour, SessionMaxAge: time.Hour, EmailBackend: "log",
		DataEncryptionKey:       make([]byte, 32),
		AppRolesFile:            write("app-roles.tsv", "club\tuser\tUser\tclub.{$DOMAIN}\n"),
		DemoPersonaRolesFile:    write("persona-roles.tsv", "member\tclub\tuser\nvolunteer\tclub\tuser\nadmin\tclub\tuser\n"),
		DemoPersonasTokenHashes: []string{strings.Repeat("ab", 32)},
		DemoWorkspaceMaxAge:     time.Hour, DemoMaxWorkspaces: 5,
		OTPLength: 6, OTPTTL: 10 * time.Minute, OTPMaxAttempts: 5,
	}
	cfg.DemoPersonasSubnet = mustPrefix(t, "127.0.0.0/8")
	// A free port for the personas listener, on 127.0.0.1.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.DemoPersonasListen = probe.Addr().String()
	probe.Close()
	config.FillRateLimits(cfg)
	st, err := store.OpenSQLite(filepath.Join(dir, "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	sender, _ := email.New(email.Config{Backend: "log"})
	srv, err := server.New(cfg, st, sender)
	if err != nil {
		t.Fatal(err)
	}
	// The public listener on every address: a connection to 127.0.0.1,
	// the personas address, must be refused; one to ::1 accepted.
	public, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 4)
	wrapped, stop, err := startDemo(ctx, cfg, srv, st, restoreguard.Open("", st, time.Now), public, errCh)
	if err != nil {
		t.Fatal(err)
	}
	defer stop(context.Background())
	hs := &http.Server{Handler: srv.Handler()}
	go hs.Serve(wrapped)
	defer hs.Close()
	port := public.Addr().(*net.TCPAddr).Port
	get := func(host string) error {
		c := &http.Client{Timeout: 2 * time.Second}
		res, err := c.Get("http://" + net.JoinHostPort(host, itoa(port)) + "/healthz")
		if err == nil {
			res.Body.Close()
		}
		return err
	}
	if err := get("127.0.0.1"); err == nil {
		t.Error("the public listener answered on the personas address")
	}
	if err := get("::1"); err != nil {
		t.Skipf("no IPv6 loopback to show the public listener still serves: %v", err)
	}
	// The personas listener answers at its address (401 without a token).
	res, err := (&http.Client{Timeout: 2 * time.Second}).Post("http://"+cfg.DemoPersonasListen+"/v1/demo/workspaces", "", nil)
	if err != nil {
		t.Fatalf("the personas listener: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("the personas listener answered %d without a token", res.StatusCode)
	}
}

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func itoa(n int) string { return strconv.Itoa(n) }
