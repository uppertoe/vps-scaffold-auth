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
// enforces it: the required e2e job runs scripts/e2e-demo.sh as a plain step,
// and nothing lets that job, or publish, pass while the step fails. This is
// a backstop against weakening ci.yml, not a parser of every workflow form.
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
	e2e, ok := jobs["e2e"]
	if !ok {
		t.Fatal("CI has no e2e job")
	}
	if e2e.cond != "" || e2e.continueOnError {
		t.Errorf("the e2e job is conditional or may fail (if: %q)", e2e.cond)
	}
	for k, v := range e2e.env {
		if k == "GOFLAGS" || strings.Contains(v, "-run") {
			t.Errorf("the e2e job's env %s=%q can change which tests run", k, v)
		}
	}
	found := false
	for _, st := range e2e.steps {
		if found {
			continue
		}
		if strings.TrimSpace(st.run) == "scripts/e2e-demo.sh" {
			if st.cond != "" || st.continueOnError || st.shell != "" {
				t.Error("the step running scripts/e2e-demo.sh is conditional, may fail, or names its own shell")
			}
			for k, v := range st.env {
				if k == "GOFLAGS" || strings.Contains(v, "-run") {
					t.Errorf("the demonstration step's env %s=%q can change which tests run", k, v)
				}
			}
			found = true
			continue
		}
		if strings.Contains(st.run, "scripts/") && writesScripts(st.run) {
			t.Errorf("a step before the demonstration step writes to scripts/: %q", st.run)
		}
	}
	if !found {
		t.Error("the e2e job does not run scripts/e2e-demo.sh")
	}
	if _, ok := jobs["e2e-demo"]; ok {
		t.Error("a separate e2e-demo job is back: a skipped job counts as passing, so the check must be a step of e2e")
	}
	pub, ok := jobs["publish"]
	if !ok {
		t.Fatal("CI has no publish job")
	}
	if !slices.Contains(pub.needs, "e2e") {
		t.Errorf("publish does not need e2e (needs %v)", pub.needs)
	}
	for name, j := range map[string]*ciJob{"e2e": e2e, "publish": pub} {
		for _, f := range []string{"always()", "failure()", "!cancelled()"} {
			if strings.Contains(j.cond, f) {
				t.Errorf("the %s job's if: %q runs it past a failure", name, j.cond)
			}
		}
	}
}

// writesScripts reports whether a step's command looks as if it writes a
// file under scripts/.
func writesScripts(run string) bool {
	for _, w := range []string{"> scripts/", ">scripts/", ">> scripts/", "tee scripts/", "cp ", "mv ", "sed -i", "chmod", "rm ", "ln "} {
		if strings.Contains(run, w) && strings.Contains(run, "scripts/") {
			return true
		}
	}
	return false
}

// ciJob is what TestServingWaitsForTheCaddyCheck reads of a CI job.
type ciJob struct {
	cond            string
	continueOnError bool
	needs           []string
	env             map[string]string
	steps           []ciStep
}

type ciStep struct {
	run             string
	cond            string
	shell           string
	continueOnError bool
	env             map[string]string
}

// parseJobs reads the jobs of a GitHub Actions workflow in the shape this
// repository writes it: two-space indentation, each job at two spaces, its
// keys at four, its env entries at six, its steps as "- " items at six with
// their keys at eight and their env entries at ten. It reads only what the
// test needs.
func parseJobs(t *testing.T, src string) map[string]*ciJob {
	t.Helper()
	jobs := map[string]*ciJob{}
	var cur *ciJob
	var step *ciStep
	inJobs, inSteps, inJobEnv, inStepEnv := false, false, false, false
	for _, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		key, val, _ := strings.Cut(trim, ":")
		val = strings.TrimSpace(val)
		switch {
		case indent == 0:
			inJobs = trim == "jobs:"
			cur, step, inSteps = nil, nil, false
		case !inJobs:
		case indent == 2:
			if val != "" {
				t.Fatalf("ci.yml: unexpected line in jobs: %q", line)
			}
			cur = &ciJob{env: map[string]string{}}
			jobs[key] = cur
			step, inSteps, inJobEnv = nil, false, false
		case indent == 4 && cur != nil:
			inSteps, inJobEnv = key == "steps", key == "env"
			switch key {
			case "if":
				cur.cond = val
			case "continue-on-error":
				cur.continueOnError = val != "false"
			case "needs":
				for _, n := range strings.Split(strings.Trim(val, "[]"), ",") {
					if n = strings.TrimSpace(n); n != "" {
						cur.needs = append(cur.needs, n)
					}
				}
			}
		case inJobEnv && indent == 6:
			cur.env[key] = val
		case inSteps && indent == 6 && strings.HasPrefix(trim, "- "):
			cur.steps = append(cur.steps, ciStep{env: map[string]string{}})
			step = &cur.steps[len(cur.steps)-1]
			inStepEnv = false
			k, v, _ := strings.Cut(strings.TrimPrefix(trim, "- "), ":")
			stepKey(step, k, strings.TrimSpace(v))
		case inSteps && indent == 8 && step != nil:
			inStepEnv = key == "env"
			stepKey(step, key, val)
		case inStepEnv && indent == 10 && step != nil:
			step.env[key] = val
		}
	}
	return jobs
}

func stepKey(st *ciStep, key, val string) {
	switch key {
	case "run":
		st.run = val
	case "if":
		st.cond = val
	case "shell":
		st.shell = val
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
