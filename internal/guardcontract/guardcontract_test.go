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

// Each auth site's security lines must sit where they take effect, every
// site whose address starts with auth. is held to them, and the text must
// hold no backtick, heredoc or environment placeholder outside a site
// address, which would let Caddy read other lines than this check does.
func TestAuthSitesAndRawText(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/auth.caddy")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	const (
		site = "\nauth.{$DOMAIN} {\n"
		xff  = "\t\theader_up X-Forwarded-For {http.request.remote.host}\n"
	)
	if !strings.Contains(text, site) || !strings.Contains(text, xff) {
		t.Fatal("deploy/auth.caddy no longer has the auth site this test edits")
	}
	// A second, complete auth site, for a second gateway's domain.
	at := strings.Index(text, site)
	end := at + strings.Index(text[at:], "\n}\n") + 3
	second := strings.Replace(text[at:end], "auth.{$DOMAIN}", "auth.example.net", 1)
	for name, c := range map[string]struct {
		text string
		want string
	}{
		"a 404 hidden in a handle": {strings.Replace(text, "\trespond @internal 404\n", "\thandle /never {\n\t\trespond @internal 404\n\t}\n", 1),
			`holds "respond @internal 404" 0 times at its top level`},
		"X-Forwarded-For on a dead inner proxy": {strings.Replace(text, xff, "\t\thandle /never {\n\t\t\treverse_proxy auth:8080 {\n\t"+xff+"\t\t\t}\n\t\t}\n", 1),
			"does not overwrite X-Forwarded-For once, directly in its reverse_proxy"},
		"a second top-level proxy": {strings.Replace(text, "\treverse_proxy auth:8080 {\n", "\treverse_proxy auth:9090\n\treverse_proxy auth:8080 {\n", 1),
			"has 2 top-level reverse_proxy blocks"},
		"a decoy auth site first": {strings.Replace(text, site, "\nauth.decoy.example {\n\trespond 200\n}\n"+site, 1),
			"auth.decoy.example { holds"},
		"a second gateway site without the lines": {text + "\nauth.example.net {\n\treverse_proxy auth-other:8080\n}\n",
			"auth.example.net { holds"},
		"no auth site":     {strings.Replace(text, site, "\nlogin.{$DOMAIN} {\n", 1), "there is no auth host site"},
		"a backtick":       {strings.Replace(text, "\trespond @internal 404\n", "\trespond @internal `404`\n", 1), "holds a backtick"},
		"a backtick decoy": {strings.Replace(text, "(role_redir) {\n", "(role_redir) {\n\t# `\n", 1), "holds a backtick"},
		"a heredoc":        {strings.Replace(text, "\trespond @internal 404\n", "\trespond @internal <<END\n\t\tnot found\n\t\tEND 404\n", 1), "holds a heredoc"},
		"an environment placeholder in a comment": {strings.Replace(text, "(role_redir) {\n", "(role_redir) {\n\t# {$GUARD}\n", 1), "environment placeholder"},
		"an environment placeholder in a guard":   {strings.Replace(text, "\t\tredir {args[2]}\n", "\t\tredir {$TARGET}\n", 1), "environment placeholder"},
	} {
		_, p := CheckServer(c.text)
		if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, c.want) }) {
			t.Errorf("%s: problems %q, want one with %q", name, p, c.want)
		}
	}
	// A second gateway's auth site that carries the lines passes.
	if _, p := CheckServer(text + "\n" + second); len(p) != 0 {
		t.Errorf("a second complete auth site: %q", p)
	}
}
