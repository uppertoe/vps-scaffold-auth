package server

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
)

// A manifest that declares the guard contract the gateway needs, or a later
// one, gives no line; one that declares none or an older one gives the line
// that tells the operator what to copy.
func TestGuardContractShortfall(t *testing.T) {
	for _, n := range []int{guardContractMin, guardContractMin + 1} {
		if line := guardContractShortfall(roles.Manifest{Contract: n}); line != "" {
			t.Errorf("contract %d: %q, want none", n, line)
		}
	}
	line := guardContractShortfall(roles.Manifest{})
	if !strings.Contains(line, "the manifest declares no guard contract and this gateway needs "+strconv.Itoa(guardContractMin)) ||
		!strings.Contains(line, "copy deploy/auth.caddy") {
		t.Errorf("no contract: %q", line)
	}
	if guardContractMin > 1 {
		old := guardContractMin - 1
		if line := guardContractShortfall(roles.Manifest{Contract: old}); !strings.Contains(line, "declares guard contract "+strconv.Itoa(old)) {
			t.Errorf("contract %d: %q", old, line)
		}
	}
}

// guardConfig is a configuration that prepare accepts, reading body as its
// manifest.
func guardConfig(t *testing.T, body, mode string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return &config.Config{
		PublicURL:         "https://auth.example.com",
		Domain:            "example.com",
		AdminEmails:       []string{"admin@example.com"},
		SessionSecret:     []byte("0123456789abcdef0123456789abcdef"),
		DataEncryptionKey: testDataKey,
		SessionTTL:        time.Hour,
		AppRolesFile:      path,
		GuardContract:     mode,
	}
}

// -check-config compares the manifest's guard contract with the gateway's
// minimum. Under enforce an older or missing contract is an error, which
// stops a deploy that runs the check; under warn it is the warning line, and the check passes.
func TestCheckConfigGuardContract(t *testing.T) {
	const app = "demo\tuser\tUser\tdemo.{$DOMAIN}\n"
	current := "@contract\t" + strconv.Itoa(guardContractMin) + "\n" + app
	for _, mode := range []string{config.GuardContractWarn, config.GuardContractEnforce} {
		if guard, err := CheckConfig(guardConfig(t, current, mode), t.Errorf); guard != "" || err != nil {
			t.Errorf("%s, current contract: %q, %v", mode, guard, err)
		}
	}
	guard, err := CheckConfig(guardConfig(t, app, config.GuardContractWarn), t.Errorf)
	if err != nil || !strings.Contains(guard, "declares no guard contract") {
		t.Errorf("warn, no contract: %q, %v; want the warning and no error", guard, err)
	}
	guard, err = CheckConfig(guardConfig(t, app, config.GuardContractEnforce), t.Errorf)
	if guard != "" || err == nil || !strings.Contains(err.Error(), "declares no guard contract") || !strings.Contains(err.Error(), "GUARD_CONTRACT=enforce") {
		t.Errorf("enforce, no contract: %q, %v; want the error", guard, err)
	}
	// The manifest read alone, when the rest of the configuration did not
	// load, reports the contract as well.
	if guard, err := CheckManifest(guardConfig(t, app, "").AppRolesFile, "example.com", t.Errorf); err != nil || !strings.Contains(guard, "declares no guard contract") {
		t.Errorf("CheckManifest, no contract: %q, %v", guard, err)
	}
}

// A start never refuses an older guard contract: it logs one warning line
// and serves. A manifest with the current contract logs nothing about it.
func TestGuardContractWarnsAtStart(t *testing.T) {
	for _, c := range []struct {
		name, manifest string
		warned         bool
	}{
		{"no contract", "", true},
		{"current contract", "@contract\t" + strconv.Itoa(guardContractMin) + "\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "app-roles.tsv")
			if err := os.WriteFile(path, []byte(c.manifest+testAppRoles), 0o600); err != nil {
				t.Fatal(err)
			}
			logs := proclogtest.Capture(t)
			testServerWith(t, func(cfg *config.Config) {
				cfg.AppRolesFile = path
				cfg.GuardContract = config.GuardContractEnforce
			})
			var warned []map[string]any
			for _, r := range logs.Records(t) {
				if msg, _ := r["msg"].(string); strings.HasPrefix(msg, "guard contract:") {
					warned = append(warned, r)
				}
			}
			switch {
			case c.warned && (len(warned) != 1 || warned[0]["level"] != "WARN"):
				t.Errorf("want one WARN line, got %v", warned)
			case !c.warned && len(warned) != 0:
				t.Errorf("want no line, got %v", warned)
			}
		})
	}
}

// The catalogues this repository ships declare at least the contract this
// gateway needs, so that a server that copies them passes -check-config.
// caddy_contract_test.go holds each catalogue to the snippets of the version it
// declares.
func TestShippedCataloguesMeetTheMinimum(t *testing.T) {
	for _, path := range []string{"../../deploy/auth.caddy", "../../deploy/standalone/Caddyfile"} {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		sc.Scan()
		f.Close()
		v, ok := strings.CutPrefix(sc.Text(), "# guard-contract: ")
		n, err := strconv.Atoi(v)
		if !ok || err != nil || n < guardContractMin {
			t.Errorf("%s: first line %q, want # guard-contract: N with N at least %d", path, sc.Text(), guardContractMin)
		}
	}
}
