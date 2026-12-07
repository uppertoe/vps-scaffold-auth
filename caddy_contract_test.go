package main

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
)

// The guard contract is an allowlist. Version N is the canonical text of a
// fixed set of named snippets, kept in testdata/guard-contract/N.caddy: the
// guards, their gates, and the strip and copy helpers they import. A
// catalogue that declares N on its first line (# guard-contract: N) must
// hold each snippet it is expected to carry with a body identical to the
// canonical one, after comments, blank lines and repeated whitespace are
// dropped. Any other line, a widened matcher, a second rewrite, a strip
// moved or a redir added, is a difference, and the check fails with a diff.
//
// A server's own snippets, under other names, are allowed: the contract
// constrains only the names it lists. The auth host's site is not a snippet,
// so it is held to its security lines instead (authSiteProblems).
//
// A new version is a new file, testdata/guard-contract/N+1.caddy, beside the
// old ones; the gateway relies on it only once guardContractMin
// (internal/server/guard_contract.go) is raised, in a later release.

// The catalogues this repository ships, with the snippets each must carry
// and the manifests rendered or written beside it. e2e/Caddyfile and the app
// kit's kitgate import deploy/auth.caddy unchanged, so it is their catalogue
// too.
var contractCatalogues = map[string]struct {
	snippets  []string
	manifests []string
}{
	"deploy/auth.caddy": {
		snippets: []string{"role", "role_gate", "role_gate_person", "role_redir",
			"auth_gate_role", "auth_gate_static", "auth_gate_person",
			"strip_client_identity", "strip_auth_cookie", "strip_public", "uncacheable_gated"},
		manifests: []string{"e2e/app-roles.tsv", "deploy/app-roles.sample.tsv"},
	},
	"deploy/standalone/Caddyfile": {
		snippets:  []string{"role", "auth_gate_role", "strip_client_identity", "strip_auth_cookie", "strip_public"},
		manifests: []string{"deploy/standalone/app-roles.tsv"},
	},
}

const contractMarker = "# guard-contract: "

// The auth host's security lines, each of which its site block holds exactly
// once, and the only line there that may name X-Forwarded-For.
var authSiteLines = []string{
	"@breakglass path /break /break/* /invite/*",
	"log_skip @breakglass",
	"@internal path /verify /healthz",
	"respond @internal 404",
	"header_up X-Forwarded-For {http.request.remote.host}",
}

// normalise returns the lines of a Caddyfile without comments, trailing
// comments and blank lines, each trimmed with its runs of whitespace
// collapsed to one space. A "#" starts a comment at the start of a line or
// after whitespace, outside a quoted string, as Caddy reads it.
func normalise(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		l = stripComment(l)
		if s := strings.Join(strings.Fields(l), " "); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// stripComment cuts a line at its comment.
func stripComment(l string) string {
	quoted := false
	for i := 0; i < len(l); i++ {
		switch {
		case l[i] == '"' && (i == 0 || l[i-1] != '\\'):
			quoted = !quoted
		case l[i] == '#' && !quoted && (i == 0 || l[i-1] == ' ' || l[i-1] == '\t'):
			return l[:i]
		}
	}
	return l
}

// snippetBodies returns each top-level snippet, (name) { ... }, by name, as
// its normalised lines from the opening line to the closing brace. A name
// defined twice is returned in dups.
func snippetBodies(lines []string) (bodies map[string][]string, dups []string) {
	bodies = map[string][]string{}
	depth := 0
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		name, ok := strings.CutSuffix(l, ") {")
		if depth == 0 && ok && strings.HasPrefix(name, "(") {
			name = strings.TrimPrefix(name, "(")
			j, d := i, 0
			for ; j < len(lines); j++ {
				if strings.HasSuffix(lines[j], "{") {
					d++
				} else if lines[j] == "}" {
					d--
				}
				if d == 0 {
					break
				}
			}
			if _, seen := bodies[name]; seen {
				dups = append(dups, name)
			}
			bodies[name] = lines[i:min(j+1, len(lines))]
			i = j
			continue
		}
		if strings.HasSuffix(l, "{") {
			depth++
		} else if l == "}" {
			depth--
		}
	}
	return bodies, dups
}

// authSite returns the normalised lines of the auth host's site block, from
// its opening line to its closing brace, or nil.
func authSite(lines []string) []string {
	for i, l := range lines {
		if strings.HasPrefix(l, "auth.") && strings.HasSuffix(l, " {") {
			d := 0
			for j := i; j < len(lines); j++ {
				if strings.HasSuffix(lines[j], "{") {
					d++
				} else if lines[j] == "}" {
					d--
				}
				if d == 0 {
					return lines[i : j+1]
				}
			}
		}
	}
	return nil
}

// lineDiff is a line diff of want and got: "-" for a line only in want, "+"
// for one only in got, " " for one in both.
func lineDiff(want, got []string) string {
	// The longest common subsequence, by dynamic programming; the snippets
	// are short.
	n, m := len(want), len(got)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if want[i] == got[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var b strings.Builder
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && want[i] == got[j]:
			b.WriteString("  " + want[i] + "\n")
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] >= lcs[i+1][j]):
			b.WriteString("+ " + got[j] + "\n")
			j++
		default:
			b.WriteString("- " + want[i] + "\n")
			i++
		}
	}
	return b.String()
}

// canonical reads version n's snippets.
func canonical(n int) (map[string][]string, error) {
	raw, err := os.ReadFile(fmt.Sprintf("testdata/guard-contract/%d.caddy", n))
	if err != nil {
		return nil, err
	}
	bodies, dups := snippetBodies(normalise(string(raw)))
	if len(dups) > 0 {
		return nil, fmt.Errorf("version %d defines %v twice", n, dups)
	}
	return bodies, nil
}

// declaredContract reads the marker on the catalogue's first line, and
// refuses a version with no canonical file.
func declaredContract(text string) (int, error) {
	first, _, _ := strings.Cut(text, "\n")
	v, ok := strings.CutPrefix(first, contractMarker)
	n, err := strconv.Atoi(v)
	if !ok || err != nil || v != strconv.Itoa(n) || n < 1 {
		return 0, fmt.Errorf("the first line is %q, not %sN", first, contractMarker)
	}
	if _, err := os.Stat(fmt.Sprintf("testdata/guard-contract/%d.caddy", n)); err != nil {
		return 0, fmt.Errorf("it declares guard contract %d, which testdata/guard-contract does not define", n)
	}
	return n, nil
}

// contractProblems lists how the catalogue text departs from guard contract
// n for the expected snippets.
func contractProblems(text string, n int, expected []string) []string {
	var problems []string
	want, err := canonical(n)
	if err != nil {
		return []string{err.Error()}
	}
	lines := normalise(text)
	got, dups := snippetBodies(lines)
	for _, d := range dups {
		problems = append(problems, fmt.Sprintf("(%s) is defined twice", d))
	}
	for _, name := range expected {
		w, ok := want[name]
		if !ok {
			problems = append(problems, fmt.Sprintf("guard contract %d has no snippet (%s); the test's list is wrong", n, name))
			continue
		}
		g, ok := got[name]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("(%s) is missing", name))
		case !slices.Equal(w, g):
			problems = append(problems, fmt.Sprintf("(%s) differs from guard contract %d:\n%s", name, n, lineDiff(w, g)))
		}
	}
	return append(problems, authSiteProblems(lines)...)
}

// authSiteProblems holds the auth host's site block to its security lines:
// each exactly once, and no other line naming X-Forwarded-For.
func authSiteProblems(lines []string) []string {
	site := authSite(lines)
	if site == nil {
		return []string{"there is no auth host site"}
	}
	var problems []string
	for _, want := range authSiteLines {
		n := 0
		for _, l := range site {
			if l == want {
				n++
			}
		}
		if n != 1 {
			problems = append(problems, fmt.Sprintf("the auth site holds %q %d times, not once", want, n))
		}
	}
	for _, l := range site {
		if strings.Contains(strings.ToLower(l), "x-forwarded-for") && l != authSiteLines[len(authSiteLines)-1] {
			problems = append(problems, fmt.Sprintf("the auth site sets X-Forwarded-For otherwise: %s", l))
		}
	}
	return problems
}

// Every catalogue this repository ships declares a guard contract on its
// first line, carries each expected snippet exactly as that version defines
// it, keeps the auth host's security lines, and is rendered beside manifests
// that declare the same number.
func TestCaddyCataloguesKeepTheirGuardContract(t *testing.T) {
	for path, c := range contractCatalogues {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		n, err := declaredContract(string(raw))
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		for _, p := range contractProblems(string(raw), n, c.snippets) {
			t.Errorf("%s: %s", path, p)
		}
		for _, m := range c.manifests {
			f, err := os.Open(m)
			if err != nil {
				t.Fatal(err)
			}
			got := roles.ParseManifest(f, "example.org", t.Errorf).Contract
			f.Close()
			if got != n {
				t.Errorf("%s declares @contract %d, but %s, its catalogue, declares %d", m, got, path, n)
			}
		}
	}
}

// inBlock makes one replacement of old by new inside the snippet or site
// that opens with header, and fails the test if there is none.
func inBlock(t *testing.T, text, header, old, new string) string {
	t.Helper()
	start := strings.Index(text, "\n"+header+"\n")
	if start < 0 {
		t.Fatalf("no %q in the catalogue", header)
	}
	end := start + 1 + strings.Index(text[start+1:], "\n}\n")
	i := strings.Index(text[start:end], old)
	if i < 0 {
		t.Fatalf("no %q in %s", old, header)
	}
	return text[:start+i] + new + text[start+i+len(old):]
}

// The check refuses every change to a named snippet that a review found,
// and every earlier one, and the auth site's departures; and it accepts
// changes Caddy reads the same, and a server's own snippet under another
// name. So is a marker that is missing, not first, or a version with no
// canonical file refused.
func TestGuardContractCheckRefusesEachChange(t *testing.T) {
	raw, err := os.ReadFile("deploy/auth.caddy")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	snips := contractCatalogues["deploy/auth.caddy"].snippets
	if p := contractProblems(text, 1, snips); len(p) != 0 {
		t.Fatalf("deploy/auth.caddy fails unchanged: %q", p)
	}
	const (
		gateRole   = "(auth_gate_role) {"
		gateStatic = "(auth_gate_static) {"
		gatePerson = "(auth_gate_person) {"
		site       = "auth.{$DOMAIN} {"
	)
	for _, e := range []struct{ name, header, old, new string }{
		// The person gate's admissions.
		{"a person matcher widened to network", gatePerson, "\t\t\theader Remote-Reader person\n\t\t}\n\t\thandle_response @allowed", "\t\t\theader Remote-Reader person\n\t\t\theader Remote-Reader network\n\t\t}\n\t\thandle_response @allowed"},
		{"a person matcher widened to any reader", gatePerson, "\t\t\theader Remote-Reader person\n", "\t\t\theader Remote-Reader *\n"},
		{"a person admission without the person", gatePerson, "@allowed {\n\t\t\tstatus 2xx\n\t\t\theader Remote-Reader person\n", "@allowed {\n\t\t\tstatus 2xx\n"},
		// Lines Caddy keeps the last of, or that are dropped.
		{"a second rewrite", gateRole, "\t\trewrite /verify\n", "\t\trewrite /verify\n\t\trewrite /healthz\n"},
		{"no rewrite", gateStatic, "\t\trewrite /verify\n", ""},
		{"a second X-Auth-Role", gateRole, "\t\theader_up X-Auth-Role \"{args[1]}\"\n", "\t\theader_up X-Auth-Role \"{args[1]}\"\n\t\theader_up X-Auth-Role \"user\"\n"},
		{"no method GET", gateRole, "\t\tmethod GET\n", ""},
		// Matchers.
		{"a second status", gateRole, "@allowed status 2xx", "@allowed status 2xx 3xx"},
		{"another status", gateStatic, "@allowed status 2xx", "@allowed status 4xx"},
		{"a renewed admission on another status", gateRole, "\t\t\tstatus 2xx\n", "\t\t\tstatus 3xx\n"},
		{"a bare handle_response", gateRole, "handle_response @allowed {", "handle_response {"},
		{"a fixed upstream", gateStatic, "reverse_proxy {vars.scaffold_gateway} {", "reverse_proxy auth:8080 {"},
		// Guard routes.
		{"redir before the gate", "(role_redir) {", "\t\timport auth_gate_role", "\t\tredir https://example.org\n\t\timport auth_gate_role"},
		{"respond after the gate", "(role_gate) {", "\t\timport uncacheable_gated\n", "\t\timport uncacheable_gated\n\t\trespond 200\n"},
		{"a forged header before the gate", "(role) {", "\t\timport auth_gate_role", "\t\trequest_header Remote-Groups admins\n\t\timport auth_gate_role"},
		{"a forged header after the gate", "(role) {", "\t\treverse_proxy {args[2]} {", "\t\trequest_header Remote-Groups admins\n\t\treverse_proxy {args[2]} {"},
		{"a strip hidden in a handle", "(role) {", "\t\trequest_header -X-Auth-Require\n", "\t\thandle /never {\n\t\t\trequest_header -X-Auth-Require\n\t\t}\n"},
		{"strip_client_identity after the gate", "(role) {", "\t\timport strip_client_identity\n", ""},
		{"role_redir outside a route", "(role_redir) {", "\troute {", "\thandle {"},
		{"the person guard on another gate", "(role_gate_person) {", "import auth_gate_person", "import auth_gate_static"},
		{"a renamed guard", "(role) {", "(role) {", "(role_v2) {"},
		// The helpers.
		{"a strip dropped", "(strip_client_identity) {", "\trequest_header -Remote-Tenant\n", ""},
		{"a public strip dropped", "(strip_public) {", "\theader_up -X-Auth-App\n", ""},
		{"a cookie strip changed", "(strip_auth_cookie) {", `(__Secure-)?`, ""},
		// The auth site.
		{"no log_skip", site, "\tlog_skip @breakglass\n", ""},
		{"no 404 for /verify", site, "\trespond @internal 404\n", ""},
		{"a second 404 line", site, "\trespond @internal 404\n", "\trespond @internal 404\n\trespond @internal 404\n"},
		{"no X-Forwarded-For overwrite", site, "\t\theader_up X-Forwarded-For {http.request.remote.host}\n", ""},
		{"a duplicate X-Forwarded-For", site, "\t\theader_up X-Forwarded-For {http.request.remote.host}\n", "\t\theader_up X-Forwarded-For {http.request.remote.host}\n\t\theader_up X-Forwarded-For {http.request.header.X-Forwarded-For}\n"},
		{"another X-Forwarded-For", site, "\t\theader_up X-Forwarded-For {http.request.remote.host}\n", "\t\theader_up X-Forwarded-For {http.request.remote.host}\n\t\theader_up +X-Forwarded-For 10.0.0.1\n"},
	} {
		if p := contractProblems(inBlock(t, text, e.header, e.old, e.new), 1, snips); len(p) == 0 {
			t.Errorf("%s: the catalogue still passes guard contract 1", e.name)
		}
	}

	// A snippet defined twice, the second with a forged header, is refused.
	twice := text + "\n(role_redir) {\n\troute {\n\t\tredir https://example.org\n\t}\n}\n"
	if p := contractProblems(twice, 1, snips); len(p) == 0 {
		t.Error("a second (role_redir) still passes guard contract 1")
	}

	// Changes Caddy reads the same pass: other indentation and spacing, a
	// trailing comment, blank lines, and a server's own snippet under
	// another name.
	same := inBlock(t, text, gateRole, "\t\tmethod GET\n", "  method   GET # always GET\n\n")
	same += "\n(open_icons) {\n\theader Cache-Control \"public, max-age=86400\"\n}\n"
	if p := contractProblems(same, 1, snips); len(p) != 0 {
		t.Errorf("changes Caddy reads the same fail: %q", p)
	}

	body := strings.SplitN(text, "\n", 2)[1]
	for name, bad := range map[string]string{
		"no marker":           body,
		"the marker second":   "#\n" + text,
		"an undefined number": contractMarker + "999\n" + body,
		"zero":                contractMarker + "0\n" + body,
		"a leading zero":      contractMarker + "01\n" + body,
	} {
		if _, err := declaredContract(bad); err == nil {
			t.Errorf("%s: the marker is accepted", name)
		}
	}
}

// The diff in a refusal shows the line added and the line removed.
func TestLineDiff(t *testing.T) {
	got := lineDiff([]string{"a", "b", "c"}, []string{"a", "x", "c", "d"})
	if want := "  a\n+ x\n- b\n  c\n+ d\n"; got != want {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want)
	}
}
