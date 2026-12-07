package guardcontract

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// The diff in a refusal shows the line added and the line removed, with two
// unchanged lines around each change and "..." for the rest.
func TestLineDiff(t *testing.T) {
	got := lineDiff([]string{"a", "b", "c"}, []string{"a", "x", "c", "d"})
	if want := "  a\n+ x\n- b\n  c\n+ d\n"; got != want {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want)
	}
	long := []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"}
	changed := slices.Clone(long)
	changed[4] = "x"
	if got, want := lineDiff(long, changed), "  ...\n  3\n  4\n+ x\n- 5\n  6\n  7\n  ...\n"; got != want {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want)
	}
}

// Comments, trailing comments and blank lines are dropped and spacing is
// collapsed, but a "#" inside a quoted string or a word is kept.
func TestNormalise(t *testing.T) {
	got := normalise("# a comment\n\t\theader_up  X-A \"#1\" # why\n\n  respond a#b\n")
	if want := []string{`header_up X-A "#1"`, "respond a#b"}; !slices.Equal(got, want) {
		t.Errorf("normalise = %q, want %q", got, want)
	}
}

// Every version this build embeds parses, defines each snippet once, and
// holds the guards and gates of version 1.
func TestEmbeddedVersions(t *testing.T) {
	names, err := Snippets(1)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"auth_gate_person", "auth_gate_role", "auth_gate_static", "role", "role_gate", "role_gate_person",
		"role_redir", "strip_auth_cookie", "strip_client_identity", "strip_public", "uncacheable_gated"}
	if !slices.Equal(names, want) {
		t.Errorf("version 1 snippets = %q, want %q", names, want)
	}
	if _, err := Canonical(999); err == nil {
		t.Error("an undefined version is read")
	}
}

// A server's catalogue is checked against every snippet of the version it
// declares: deploy/auth.caddy, which carries them all, passes; the
// standalone catalogue, which carries only the role guard, does not; and a
// catalogue without the marker is refused before anything else.
func TestCheckServer(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if n, p := CheckServer(read("../../deploy/auth.caddy")); n != 1 || len(p) != 0 {
		t.Errorf("deploy/auth.caddy: version %d, problems %q", n, p)
	}
	if _, p := CheckServer(read("../../deploy/standalone/Caddyfile")); !slices.Contains(p, "(role_gate) is missing") {
		t.Errorf("the standalone catalogue as a server's: %q", p)
	}
	text := read("../../deploy/auth.caddy")
	if n, p := CheckServer(strings.SplitN(text, "\n", 2)[1]); n != 0 || len(p) != 1 || !strings.Contains(p[0], "not "+Marker+"N") {
		t.Errorf("no marker: version %d, problems %q", n, p)
	}
	// A stray closing brace at the top level hides nothing after it.
	if _, p := CheckServer(strings.Replace(text, "\n(role) {\n", "\n}\n(role) {\n", 1)); len(p) != 0 {
		t.Errorf("a stray brace: %q", p)
	}
}
