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
	"slices"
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
	t.Setenv("DEMO_CAPTURE_SMTP", "172.30.0.3:2525")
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

// The demonstration gateway serves only because the end-to-end check that
// Caddy's container cannot reach the personas listener (P14) exists and CI
// enforces it: the e2e-demo job exists, is unconditional, runs
// scripts/e2e-demo.sh in an unconditional step, and both the e2e job and
// the publish job need it. Removing or weakening any of that fails here.
func TestServingWaitsForTheCaddyCheck(t *testing.T) {
	if buildIncomplete() != nil {
		return // not serving: nothing to guard
	}
	if caddyCheckPending {
		t.Fatal("buildIncomplete lets the demonstration gateway serve while the check that Caddy cannot reach the personas listener is pending")
	}
	src, err := os.ReadFile("e2e/demo/demo_test.go")
	if err != nil || !strings.Contains(string(src), "func TestCaddyCannotReachThePersonasListener(") {
		t.Fatal("the demonstration gateway serves, but e2e/demo has no TestCaddyCannotReachThePersonasListener")
	}
	raw, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	jobs := parseJobs(t, string(raw))
	demo, ok := jobs["e2e-demo"]
	if !ok {
		t.Fatal("CI has no e2e-demo job")
	}
	if demo.cond != "" {
		t.Errorf("the e2e-demo job is conditional: if: %s", demo.cond)
	}
	runs := false
	for _, st := range demo.steps {
		if strings.TrimSpace(st.run) == "scripts/e2e-demo.sh" {
			if st.cond != "" || st.continueOnError {
				t.Errorf("the step running scripts/e2e-demo.sh is conditional or may fail")
			}
			runs = true
		}
	}
	if !runs {
		t.Error("the e2e-demo job does not run scripts/e2e-demo.sh")
	}
	for _, name := range []string{"e2e", "publish"} {
		j, ok := jobs[name]
		if !ok {
			t.Errorf("CI has no %s job", name)
			continue
		}
		if !slices.Contains(j.needs, "e2e-demo") {
			t.Errorf("the %s job does not need e2e-demo (needs %v)", name, j.needs)
		}
	}
}

// ciJob is what TestServingWaitsForTheCaddyCheck reads of a CI job.
type ciJob struct {
	cond  string
	needs []string
	steps []ciStep
}

type ciStep struct {
	run             string
	cond            string
	continueOnError bool
}

// parseJobs reads the jobs of a GitHub Actions workflow in the shape this
// repository writes it: two-space indentation, each job at two spaces, its
// keys at four, its steps as "- " items at six with their keys at eight.
// It reads only what the test needs and fails on a shape it does not
// expect, so a reformatted file cannot slip through.
func parseJobs(t *testing.T, src string) map[string]*ciJob {
	t.Helper()
	jobs := map[string]*ciJob{}
	var cur *ciJob
	var step *ciStep
	inJobs, inSteps := false, false
	for _, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		switch {
		case indent == 0:
			inJobs = trim == "jobs:"
			cur, step, inSteps = nil, nil, false
		case !inJobs:
		case indent == 2:
			name, rest, ok := strings.Cut(trim, ":")
			if !ok || strings.TrimSpace(rest) != "" {
				t.Fatalf("ci.yml: unexpected line in jobs: %q", line)
			}
			cur = &ciJob{}
			jobs[name] = cur
			step, inSteps = nil, false
		case indent == 4 && cur != nil:
			key, val, _ := strings.Cut(trim, ":")
			val = strings.TrimSpace(val)
			inSteps = key == "steps"
			switch key {
			case "if":
				cur.cond = val
			case "needs":
				val = strings.Trim(val, "[]")
				for _, n := range strings.Split(val, ",") {
					if n = strings.TrimSpace(n); n != "" {
						cur.needs = append(cur.needs, n)
					}
				}
			}
		case inSteps && indent == 6 && strings.HasPrefix(trim, "- "):
			step = &ciStep{}
			cur.steps = append(cur.steps, *step)
			step = &cur.steps[len(cur.steps)-1]
			stepKey(step, strings.TrimPrefix(trim, "- "))
		case inSteps && indent == 8 && step != nil:
			stepKey(step, trim)
		}
	}
	return jobs
}

func stepKey(st *ciStep, kv string) {
	key, val, _ := strings.Cut(kv, ":")
	val = strings.TrimSpace(val)
	switch key {
	case "run":
		st.run = val
	case "if":
		st.cond = val
	case "continue-on-error":
		st.continueOnError = val != "false"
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
