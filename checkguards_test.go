package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// -check-guards passes the shipped catalogue with one line, and refuses a
// server's copy whose content has drifted while it keeps its marker, with
// the diff, a missing file, and a copy without the marker. It needs no
// settings.
func TestCheckGuards(t *testing.T) {
	for _, k := range []string{"APP_ROLES_FILE", "AUTH_PUBLIC_URL", "DOMAIN", "SESSION_SECRET"} {
		t.Setenv(k, "")
	}
	run := func(path string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := runCheckGuards(path, &out, &errOut)
		return code, out.String(), errOut.String()
	}
	if code, out, errOut := run("deploy/auth.caddy"); code != 0 || out != "deploy/auth.caddy keeps guard contract 1.\n" || errOut != "" {
		t.Errorf("deploy/auth.caddy: code %d, stdout %q, stderr %q", code, out, errOut)
	}
	raw, err := os.ReadFile("deploy/auth.caddy")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The person gate's @allowed matcher widened to a network: the marker
	// still says 1, which is all -check-config sees.
	text := string(raw)
	at := strings.Index(text, "(auth_gate_person) {")
	widened := strings.Replace(text[at:], "\t\t\theader Remote-Reader person\n\t\t}\n\t\thandle_response @allowed", "\t\t\theader Remote-Reader person\n\t\t\theader Remote-Reader network\n\t\t}\n\t\thandle_response @allowed", 1)
	drifted := write("drifted.caddy", text[:at]+widened)
	code, out, errOut := run(drifted)
	if code != 1 || out != "" || !strings.Contains(errOut, "(auth_gate_person) differs from guard contract 1") ||
		!strings.Contains(errOut, "+ header Remote-Reader network") || !strings.Contains(errOut, "Copy deploy/auth.caddy") {
		t.Errorf("drifted: code %d, stdout %q, stderr %q", code, out, errOut)
	}
	unmarked := write("unmarked.caddy", strings.SplitN(string(raw), "\n", 2)[1])
	if code, _, errOut := run(unmarked); code != 1 || !strings.Contains(errOut, "not # guard-contract: N") {
		t.Errorf("no marker: code %d, stderr %q", code, errOut)
	}
	if code, _, errOut := run(filepath.Join(dir, "missing.caddy")); code != 1 || !strings.Contains(errOut, "problem:") {
		t.Errorf("missing file: code %d, stderr %q", code, errOut)
	}
	if code, _, errOut := run(write("huge.caddy", strings.Repeat("#\n", maxCatalogue))); code != 1 || !strings.Contains(errOut, "larger than") {
		t.Errorf("huge file: code %d, stderr %q", code, errOut)
	}
}
