// Package guardcontract checks a Caddy catalogue against the guard contract
// it declares on its first line (# guard-contract: N).
//
// The guard contract is an allowlist. Version N is the canonical text of a
// fixed set of named snippets, embedded from versions/N.caddy: the guards,
// their gates, and the strip and copy helpers they import. A catalogue that
// declares N must hold each snippet it is expected to carry with a body
// identical to the canonical one, after comments, blank lines and repeated
// whitespace are dropped, and must define none of them twice. Any other line
// (a widened matcher, a second rewrite, a strip moved, a redir added) is a
// difference, reported with a line diff.
//
// A server's own snippets, under other names, are allowed: the contract
// constrains only the names it lists. The auth host's site is not a snippet,
// so it is held to its security lines instead (AuthSiteLines).
//
// A new version is a new file, versions/N+1.caddy, beside the old ones. A
// released version's file never changes.
package guardcontract

import (
	"embed"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

//go:embed versions/*.caddy
var versions embed.FS

// Marker starts a catalogue's first line, followed by its version.
const Marker = "# guard-contract: "

// AuthSiteLines are the auth host's security lines: the break-glass and
// invitation links kept out of the access log, the 404 for the gateway's
// internal paths, and, last, the overwrite of X-Forwarded-For. Every auth
// site holds each exactly once where it takes effect (authSite), and no
// other line naming X-Forwarded-For.
var AuthSiteLines = []string{
	"@breakglass path /break /break/* /invite/*",
	"log_skip @breakglass",
	"@internal path /verify /healthz",
	"respond @internal 404",
	forwardedFor,
}

const forwardedFor = "header_up X-Forwarded-For {http.request.remote.host}"

// Canonical returns version n's snippets by name, as normalised lines from
// each snippet's opening line to its closing brace.
func Canonical(n int) (map[string][]string, error) {
	raw, err := versions.ReadFile("versions/" + strconv.Itoa(n) + ".caddy")
	if err != nil {
		return nil, fmt.Errorf("guard contract %d is not defined", n)
	}
	bodies, dups := snippetBodies(normalise(string(raw)))
	if len(dups) > 0 {
		return nil, fmt.Errorf("guard contract %d defines %v twice", n, dups)
	}
	return bodies, nil
}

// Snippets returns the names of version n's snippets, sorted: the set a
// server's catalogue, which carries them all, must hold.
func Snippets(n int) ([]string, error) {
	bodies, err := Canonical(n)
	if err != nil {
		return nil, err
	}
	var names []string
	for name := range bodies {
		names = append(names, name)
	}
	slices.Sort(names)
	return names, nil
}

// Declared reads the marker on the catalogue's first line, and refuses a
// version this build does not define.
func Declared(text string) (int, error) {
	first, _, _ := strings.Cut(text, "\n")
	first = strings.TrimRight(first, "\r")
	v, ok := strings.CutPrefix(first, Marker)
	n, err := strconv.Atoi(v)
	if !ok || err != nil || v != strconv.Itoa(n) || n < 1 {
		return 0, fmt.Errorf("the first line is %q, not %sN", first, Marker)
	}
	if _, err := Canonical(n); err != nil {
		return 0, fmt.Errorf("it declares guard contract %d, which this gateway does not define", n)
	}
	return n, nil
}

// Problems lists how the catalogue text departs from guard contract n for
// the expected snippets and the auth host's site.
func Problems(text string, n int, expected []string) []string {
	want, err := Canonical(n)
	if err != nil {
		return []string{err.Error()}
	}
	var problems []string
	lines := normalise(text)
	got, dups := snippetBodies(lines)
	for _, d := range dups {
		problems = append(problems, fmt.Sprintf("(%s) is defined twice", d))
	}
	for _, name := range expected {
		w, ok := want[name]
		if !ok {
			problems = append(problems, fmt.Sprintf("guard contract %d has no snippet (%s)", n, name))
			continue
		}
		g, ok := got[name]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("(%s) is missing", name))
		case !slices.Equal(w, g):
			problems = append(problems, fmt.Sprintf("(%s) differs from guard contract %d (- the contract, + this catalogue):\n%s", name, n, lineDiff(w, g)))
		}
	}
	problems = append(problems, rawProblems(text)...)
	return append(problems, authSiteProblems(lines)...)
}

// CheckServer checks a server's catalogue: the version its first line
// declares, every snippet of that version, and the auth host's site. It
// returns the declared version, 0 when the marker is unusable.
func CheckServer(text string) (int, []string) {
	n, err := Declared(text)
	if err != nil {
		return 0, []string{err.Error()}
	}
	names, err := Snippets(n)
	if err != nil {
		return n, []string{err.Error()}
	}
	return n, Problems(text, n, names)
}

// normalise returns the lines of a Caddyfile without comments, trailing
// comments and blank lines, each trimmed with its runs of whitespace
// collapsed to one space.
func normalise(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if s := strings.Join(strings.Fields(stripComment(l)), " "); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// stripComment cuts a line at its comment: a "#" at the start of the line or
// after whitespace, outside a quoted string, as Caddy reads it.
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

// blockEnd returns the index of the line that closes the block opened on
// lines[i], or the last line when the block is not closed.
func blockEnd(lines []string, i int) int {
	d := 0
	for j := i; j < len(lines); j++ {
		if strings.HasSuffix(lines[j], "{") {
			d++
		} else if lines[j] == "}" {
			d--
		}
		if d <= 0 {
			return j
		}
	}
	return len(lines) - 1
}

// snippetBodies returns each top-level snippet, (name) { ... }, by name, as
// its normalised lines from the opening line to the closing brace. A name
// defined twice is returned in dups.
func snippetBodies(lines []string) (bodies map[string][]string, dups []string) {
	bodies = map[string][]string{}
	for i := 0; i < len(lines); i++ {
		end := blockEnd(lines, i)
		name, ok := strings.CutSuffix(lines[i], ") {")
		if ok && strings.HasPrefix(name, "(") {
			name = strings.TrimPrefix(name, "(")
			if _, seen := bodies[name]; seen {
				dups = append(dups, name)
			}
			bodies[name] = lines[i : end+1]
		}
		i = end
	}
	return bodies, dups
}

// rawProblems refuses what would let the text Caddy reads differ from the
// text checked here: a backtick, which opens a token that may hold any lines,
// braces and "#" included; a heredoc ("<<"); and an environment placeholder
// ("{$"), which Caddy replaces before it parses the file, comments included,
// anywhere but in a site address line, where the catalogue names its domain.
func rawProblems(text string) []string {
	var problems []string
	depth := 0
	for i, raw := range strings.Split(text, "\n") {
		code := stripComment(raw)
		s := strings.Join(strings.Fields(code), " ")
		if strings.Contains(raw, "`") {
			problems = append(problems, fmt.Sprintf("line %d holds a backtick, which this check does not read as Caddy does; write the value in double quotes", i+1))
		}
		if strings.Contains(raw, "<<") {
			problems = append(problems, fmt.Sprintf("line %d holds a heredoc (<<), which this check does not read as Caddy does", i+1))
		}
		if strings.Contains(raw, "{$") {
			site := depth == 0 && code == raw && strings.HasSuffix(s, " {") && !strings.HasPrefix(s, "(")
			if !site {
				problems = append(problems, fmt.Sprintf("line %d holds an environment placeholder ({$...}) outside a site address; Caddy replaces it before it reads the file, comments included", i+1))
			}
		}
		if strings.HasSuffix(s, "{") {
			depth++
		} else if s == "}" {
			depth--
		}
	}
	return problems
}

// authSiteProblems holds every top-level site whose address starts with
// "auth." to AuthSiteLines, and requires at least one such site. In each,
// the first four lines sit at the site's top level, each once; the site has
// one top-level reverse_proxy, whose direct children hold the
// X-Forwarded-For overwrite once; and no other line names X-Forwarded-For.
func authSiteProblems(lines []string) []string {
	var problems []string
	sites := 0
	for i := 0; i < len(lines); i++ {
		end := blockEnd(lines, i)
		if strings.HasPrefix(lines[i], "auth.") && strings.HasSuffix(lines[i], " {") {
			sites++
			problems = append(problems, authSite(lines[i], lines[i+1:end])...)
		}
		i = end
	}
	if sites == 0 {
		return []string{"there is no auth host site"}
	}
	return problems
}

// children returns the top-level lines of a block's body, and for each one
// that opens a block, the body of that block.
func children(body []string) (tops []string, blocks map[int][]string) {
	blocks = map[int][]string{}
	for i := 0; i < len(body); i++ {
		end := blockEnd(body, i)
		tops = append(tops, body[i])
		if end > i {
			blocks[len(tops)-1] = body[i+1 : end]
		}
		i = end
	}
	return tops, blocks
}

func authSite(address string, body []string) []string {
	var problems []string
	bad := func(format string, args ...any) {
		problems = append(problems, address+" "+fmt.Sprintf(format, args...))
	}
	count := func(lines []string, want string) int {
		n := 0
		for _, l := range lines {
			if l == want {
				n++
			}
		}
		return n
	}
	tops, blocks := children(body)
	for _, want := range AuthSiteLines[:len(AuthSiteLines)-1] {
		if top, all := count(tops, want), count(body, want); top != 1 || all != 1 {
			bad("holds %q %d times at its top level and %d times in all, not once at its top level", want, top, all)
		}
	}
	var proxies []int
	for k, l := range tops {
		if strings.HasPrefix(l, "reverse_proxy ") {
			proxies = append(proxies, k)
		}
	}
	if len(proxies) != 1 {
		bad("has %d top-level reverse_proxy blocks, not one", len(proxies))
	} else if inner, _ := children(blocks[proxies[0]]); count(inner, forwardedFor) != 1 || count(body, forwardedFor) != 1 {
		bad("does not overwrite X-Forwarded-For once, directly in its reverse_proxy, with %q", forwardedFor)
	}
	for _, l := range body {
		if strings.Contains(strings.ToLower(l), "x-forwarded-for") && l != forwardedFor {
			bad("sets X-Forwarded-For otherwise: %s", l)
		}
	}
	return problems
}

// diffContext is how many unchanged lines lineDiff shows around a change.
const diffContext = 2

// lineDiff is a line diff of want and got: "-" for a line only in want, "+"
// for one only in got, " " for one in both. Unchanged lines further than
// diffContext from a change are shown as one "  ..." line.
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
	var rows []string
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && want[i] == got[j]:
			rows = append(rows, "  "+want[i])
			i++
			j++
		case j < m && (i == n || lcs[i][j+1] >= lcs[i+1][j]):
			rows = append(rows, "+ "+got[j])
			j++
		default:
			rows = append(rows, "- "+want[i])
			i++
		}
	}
	var b strings.Builder
	gap := false
	for k, r := range rows {
		near := false
		for d := max(0, k-diffContext); d <= min(len(rows)-1, k+diffContext); d++ {
			if !strings.HasPrefix(rows[d], "  ") {
				near = true
				break
			}
		}
		if !near {
			if !gap {
				b.WriteString("  ...\n")
			}
			gap = true
			continue
		}
		gap = false
		b.WriteString(r + "\n")
	}
	return b.String()
}
