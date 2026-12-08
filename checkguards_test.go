package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"slices"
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
	if code, out, errOut := run("deploy/auth.caddy"); code != 0 || out != "deploy/auth.caddy keeps guard contract 3.\n" || errOut != "" {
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
	// still says 2, which is all -check-config sees.
	text := string(raw)
	at := strings.Index(text, "(auth_gate_person) {")
	widened := strings.Replace(text[at:], "\t\t\theader Remote-Reader person\n\t\t}\n\t\thandle_response @allowed", "\t\t\theader Remote-Reader person\n\t\t\theader Remote-Reader network\n\t\t}\n\t\thandle_response @allowed", 1)
	drifted := write("drifted.caddy", text[:at]+widened)
	code, out, errOut := run(drifted)
	if code != 1 || out != "" || !strings.Contains(errOut, "(auth_gate_person) differs from guard contract 3") ||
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

// A command flag given an empty value is reported, so main exits rather
// than starting the gateway; a flag not given, or given a value, is not.
func TestEmptyCommandFlags(t *testing.T) {
	parse := func(args ...string) []string {
		fs := flag.NewFlagSet("auth", flag.ContinueOnError)
		for _, name := range commandFlags {
			fs.String(name, "", "")
		}
		fs.Bool("check-config", false, "")
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return emptyCommandFlags(fs)
	}
	if got := parse(); len(got) != 0 {
		t.Errorf("no flags: %q", got)
	}
	if got := parse("-check-guards", "/c", "-check-config"); len(got) != 0 {
		t.Errorf("flags with values: %q", got)
	}
	got := parse("-check-guards", "", "-seed=", "-totp-enroll", " ", "-totp-remove", "", "-init", "")
	if want := []string{"check-guards", "init", "seed", "totp-enroll", "totp-remove"}; !slices.Equal(got, want) {
		t.Errorf("empty flags: %q, want %q", got, want)
	}
}
