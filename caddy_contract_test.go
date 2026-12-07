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

// A catalogue is read as a tree of blocks, so that every rule below holds a
// line at its place: a strip counts only where the guard runs it, not inside
// a handle that may never match.
type caddyNode struct {
	line string // trimmed, without comments
	at   int    // line number in the file
	kids []*caddyNode
}

// parseCaddy reads text into its top-level nodes. A line ending in "{" opens
// a block and a line of "}" closes it; any other line is a leaf. Comments and
// blank lines are dropped.
func parseCaddy(text string) []*caddyNode {
	root := &caddyNode{}
	stack := []*caddyNode{root}
	for i, l := range strings.Split(text, "\n") {
		s := strings.TrimSpace(l)
		switch {
		case s == "" || strings.HasPrefix(s, "#"):
		case s == "}":
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		default:
			n := &caddyNode{line: s, at: i + 1}
			top := stack[len(stack)-1]
			top.kids = append(top.kids, n)
			if strings.HasSuffix(s, "{") {
				stack = append(stack, n)
			}
		}
	}
	return root.kids
}

// lines returns the lines of n's direct children.
func (n *caddyNode) lines() []string {
	var out []string
	for _, k := range n.kids {
		out = append(out, k.line)
	}
	return out
}

// walk calls f on n and every node below it.
func (n *caddyNode) walk(f func(*caddyNode)) {
	f(n)
	for _, k := range n.kids {
		k.walk(f)
	}
}

// guardContractLines are the lines one version of the guard contract adds to
// the versions before it. A catalogue that declares version N on its first
// line (# guard-contract: N) keeps the lines of every version up to N, and
// may keep more. A new version is defined by appending its lines to
// guardContracts; the gateway relies on it only once guardContractMin
// (internal/server/guard_contract.go) is raised, in a later release.
type guardContractLines struct {
	// clientStrips are the headers every guard deletes from the client's
	// request before it asks the gateway, at the top level of its route:
	// by importing strip_client_identity, whose own top-level lines count,
	// or by its own request_header lines.
	clientStrips []string
	// gateSends are the direct children of every gate's reverse_proxy to
	// the gateway.
	gateSends []string
	// personGateSends are what the person gate's reverse_proxy also sends.
	personGateSends []string
	// admissionCopies are the headers every admission (each handle_response
	// of a gate) copies from the gateway's answer to the app's request.
	admissionCopies []string
	// publicStrips are the headers strip_public deletes on a public route.
	publicStrips []string
	// authSite are the direct children of the auth host's site block, and
	// authProxy those of its reverse_proxy to the gateway.
	authSite, authProxy []string
	// structure is true for the version that brought the rules of shape:
	// see structureProblems.
	structure bool
}

// guardContracts are the versions of the guard contract, in order, from 1.
// Version 1 is the catalogue as it stood when the marker was introduced
// (December 2026), the client strips of X-Auth-App, X-Auth-Role,
// X-Auth-Require and Remote-Tenant included: no catalogue declared a number
// before it, so there is no older numbered set to tell apart. The deletion of
// a client's Remote-Assertion-ML-DSA-87 is not in version 1. A catalogue may
// carry it while declaring 1; it becomes version 2 in the release that first
// sends that header, as the gateway then relies on it.
var guardContracts = []guardContractLines{
	1: {
		clientStrips: []string{"Remote-User", "Remote-Email", "Remote-Groups", "Remote-Name", "Remote-Roles", "Remote-Reader",
			"X-Reader", "Remote-Tenant", "Remote-Assertion", "X-Auth-App", "X-Auth-Role", "X-Auth-Require"},
		gateSends: []string{"method GET", "rewrite /verify", "header_up X-Forwarded-Method {method}", "header_up X-Forwarded-Uri {uri}",
			`header_up X-Auth-App "{args[0]}"`, `header_up X-Auth-Role "{args[1]}"`},
		personGateSends: []string{"header_up X-Auth-Require person"},
		admissionCopies: []string{"Remote-User", "Remote-Email", "Remote-Roles", "Remote-Assertion"},
		publicStrips: []string{"Remote-User", "Remote-Email", "Remote-Groups", "Remote-Roles", "Remote-Reader", "Remote-Assertion",
			"Remote-Name", "X-Reader", "X-Auth-App", "X-Auth-Role", "X-Auth-Require", "Remote-Tenant"},
		authSite: []string{"@breakglass path /break /break/* /invite/*", "log_skip @breakglass",
			"@internal path /verify /healthz", "respond @internal 404"},
		authProxy: []string{"header_up X-Forwarded-For {http.request.remote.host}"},
		structure: true,
	},
}

// The guards and gates are named, not found by what they contain, so that a
// guard or gate that loses a line cannot drop out of the check.
var (
	contractGuards = []string{"role", "role_gate", "role_gate_person", "role_redir"}
	contractGates  = []string{"auth_gate_role", "auth_gate_static", "auth_gate_person"}
	// The person guard's gate, whose every admission needs a person.
	contractPersonGate = "auth_gate_person"
)

// The catalogues this repository ships, each with the manifests that are
// rendered or written beside it. e2e/Caddyfile and the app kit's kitgate
// import deploy/auth.caddy unchanged, so it is their catalogue too.
var contractCatalogues = map[string][]string{
	"deploy/auth.caddy":           {"e2e/app-roles.tsv", "deploy/app-roles.sample.tsv"},
	"deploy/standalone/Caddyfile": {"deploy/standalone/app-roles.tsv"},
}

const (
	contractMarker = "# guard-contract: "
	gatewayProxy   = "reverse_proxy {vars.scaffold_gateway} {"
	cookieStrip    = `header_up Cookie "(^|;\s*)(__Secure-)?vps_auth_session=[^;]*" ""`
	cookieAdd      = "header +Set-Cookie {http.reverse_proxy.header.Set-Cookie}"
	cookiePlain    = "header Set-Cookie vps_auth_session=*"
	cookieSecure   = "header Set-Cookie __Secure-vps_auth_session=*"
	readerPerson   = "header Remote-Reader person"
)

// declaredContract reads the marker on the catalogue's first line.
func declaredContract(text string) (int, error) {
	first, _, _ := strings.Cut(text, "\n")
	v, ok := strings.CutPrefix(first, contractMarker)
	n, err := strconv.Atoi(v)
	if !ok || err != nil || v != strconv.Itoa(n) {
		return 0, fmt.Errorf("the first line is %q, not %sN", first, contractMarker)
	}
	if n < 1 || n >= len(guardContracts) {
		return 0, fmt.Errorf("it declares guard contract %d, which caddy_contract_test.go does not define", n)
	}
	return n, nil
}

// catalogue is a parsed catalogue: its snippets by name and its auth site.
type catalogue struct {
	snips map[string]*caddyNode
	auth  *caddyNode
}

func readCatalogue(text string) catalogue {
	c := catalogue{snips: map[string]*caddyNode{}}
	for _, n := range parseCaddy(text) {
		if name, ok := strings.CutSuffix(n.line, ") {"); ok && strings.HasPrefix(name, "(") {
			c.snips[strings.TrimPrefix(name, "(")] = n
		} else if strings.HasPrefix(n.line, "auth.") && strings.HasSuffix(n.line, " {") {
			c.auth = n
		}
	}
	return c
}

// guardRoute returns the guard's route block, the gate it imports at the
// route's top level, and the route's top-level lines before that import.
func (c catalogue) guardRoute(guard string) (route *caddyNode, gate string, before []string) {
	g := c.snips[guard]
	if g == nil || len(g.kids) != 1 || g.kids[0].line != "route {" {
		return nil, "", nil
	}
	route = g.kids[0]
	for _, k := range route.kids {
		for _, name := range contractGates {
			if strings.HasPrefix(k.line, "import "+name+" ") {
				return route, name, before
			}
		}
		before = append(before, k.line)
	}
	return route, "", nil
}

// gateProxy returns the gate's reverse_proxy to the gateway: the gate's one
// direct child, which must name the gateway the site sets.
func (c catalogue) gateProxy(gate string) *caddyNode {
	g := c.snips[gate]
	if g == nil || len(g.kids) != 1 || g.kids[0].line != gatewayProxy {
		return nil
	}
	return g.kids[0]
}

// contractProblems lists each line of guard contract n, and of the versions
// before it, that the catalogue text does not keep where it must.
func contractProblems(text string, n int) []string {
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	c := readCatalogue(text)
	for _, name := range []string{"strip_client_identity", "strip_auth_cookie", "strip_public"} {
		if c.snips[name] == nil {
			bad("there is no (%s) snippet", name)
		}
	}
	if c.auth == nil {
		bad("there is no auth host site")
	}
	var guards, gates []string
	for _, g := range contractGuards {
		if c.snips[g] != nil {
			guards = append(guards, g)
		}
	}
	for _, g := range contractGates {
		if c.snips[g] != nil {
			gates = append(gates, g)
		}
	}
	if len(guards) == 0 || len(gates) == 0 {
		bad("found %d guards and %d gates; the test no longer reads the catalogue", len(guards), len(gates))
	}
	clientStrips := map[string]bool{}
	if s := c.snips["strip_client_identity"]; s != nil {
		for _, l := range s.lines() {
			if h, ok := strings.CutPrefix(l, "request_header -"); ok {
				clientStrips[h] = true
			}
		}
	}

	for v := 1; v <= n; v++ {
		cv := guardContracts[v]
		for _, guard := range guards {
			route, gate, before := c.guardRoute(guard)
			if route == nil {
				bad("guard contract %d: (%s) is not one route block", v, guard)
				continue
			}
			if gate == "" {
				bad("guard contract %d: (%s) imports no gate at the top level of its route", v, guard)
				continue
			}
			if guard == "role_gate_person" && gate != contractPersonGate {
				bad("guard contract %d: (role_gate_person) imports %s, not %s", v, gate, contractPersonGate)
			}
			deleted := map[string]bool{}
			for _, l := range before {
				if l == "import strip_client_identity" {
					for h := range clientStrips {
						deleted[h] = true
					}
				}
				if h, ok := strings.CutPrefix(l, "request_header -"); ok {
					deleted[h] = true
				}
			}
			for _, h := range cv.clientStrips {
				if !deleted[h] {
					bad("guard contract %d: (%s) does not delete a client's %s at the top of its route, before its gate", v, guard, h)
				}
			}
		}
		for _, gate := range gates {
			p := c.gateProxy(gate)
			if p == nil {
				bad("guard contract %d: (%s) does not ask the gateway the site names, with %q", v, gate, gatewayProxy)
				continue
			}
			for _, line := range cv.gateSends {
				if !slices.Contains(p.lines(), line) {
					bad("guard contract %d: (%s) does not send %s", v, gate, line)
				}
			}
			if gate == contractPersonGate {
				for _, line := range cv.personGateSends {
					if !slices.Contains(p.lines(), line) {
						bad("guard contract %d: (%s) does not send %s", v, gate, line)
					}
				}
			}
			for _, k := range p.kids {
				if !strings.HasPrefix(k.line, "handle_response") {
					continue
				}
				for _, h := range cv.admissionCopies {
					if !slices.Contains(k.lines(), "request_header "+h+" {http.reverse_proxy.header."+h+"}") {
						bad("guard contract %d: an admission in (%s) does not copy %s", v, gate, h)
					}
				}
			}
		}
		for _, h := range cv.publicStrips {
			if s := c.snips["strip_public"]; s != nil && !slices.Contains(s.lines(), "header_up -"+h) {
				bad("guard contract %d: strip_public does not delete a client's %s", v, h)
			}
		}
		if c.auth != nil {
			for _, line := range cv.authSite {
				if !slices.Contains(c.auth.lines(), line) {
					bad("guard contract %d: the auth site lacks %s", v, line)
				}
			}
			proxy := false
			for _, k := range c.auth.kids {
				if strings.HasPrefix(k.line, "reverse_proxy ") {
					proxy = true
					for _, line := range cv.authProxy {
						if !slices.Contains(k.lines(), line) {
							bad("guard contract %d: the auth site's proxy lacks %s", v, line)
						}
					}
				}
			}
			if !proxy {
				bad("guard contract %d: the auth site has no reverse_proxy", v)
			}
		}
		if cv.structure {
			problems = append(problems, structureProblems(v, c, guards, gates)...)
		}
	}
	return problems
}

// structureProblems checks the rules of shape of guard contract v:
//   - every admission is a handle_response that names a matcher, and every
//     such matcher's only status condition is exactly "status 2xx";
//   - every admission of the person gate needs header Remote-Reader person;
//   - every gate adds a renewed session cookie to the browser's response,
//     from a matcher that names the cookie under both names;
//   - strip_auth_cookie and strip_public delete the session cookie under
//     both names, and every reverse_proxy in a guard imports
//     strip_auth_cookie.
func structureProblems(v int, c catalogue, guards, gates []string) []string {
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	for _, gate := range gates {
		p := c.gateProxy(gate)
		if p == nil {
			continue // reported by contractProblems
		}
		admissions, renewed := 0, false
		for _, k := range p.kids {
			name, ok := strings.CutPrefix(k.line, "handle_response")
			if !ok {
				continue
			}
			admissions++
			name = strings.TrimSpace(strings.TrimSuffix(name, "{"))
			if !strings.HasPrefix(name, "@") {
				bad("guard contract %d: (%s) line %d: a handle_response that names no matcher", v, gate, k.at)
				continue
			}
			var conds []string
			for _, m := range p.kids {
				if m.line == name+" {" {
					conds = m.lines()
				} else if rest, ok := strings.CutPrefix(m.line, name+" "); ok && !strings.HasSuffix(rest, "{") {
					conds = []string{rest}
				}
			}
			var statuses []string
			for _, cond := range conds {
				if strings.HasPrefix(cond, "status") {
					statuses = append(statuses, cond)
				}
			}
			if len(statuses) != 1 || statuses[0] != "status 2xx" {
				bad("guard contract %d: (%s) matcher %s has status conditions %q, not only status 2xx", v, gate, name, statuses)
			}
			if gate == contractPersonGate && !slices.Contains(conds, readerPerson) {
				bad("guard contract %d: (%s) matcher %s admits without %s", v, gate, name, readerPerson)
			}
			if slices.Contains(k.lines(), cookieAdd) {
				if !slices.Contains(conds, cookiePlain) || !slices.Contains(conds, cookieSecure) {
					bad("guard contract %d: (%s) adds a renewed cookie that %s does not match under both names", v, gate, name)
					continue
				}
				renewed = true
			}
		}
		if admissions == 0 {
			bad("guard contract %d: (%s) admits nobody", v, gate)
		}
		if !renewed {
			bad("guard contract %d: (%s) never passes a renewed session cookie to the browser", v, gate)
		}
	}
	for _, name := range []string{"strip_auth_cookie", "strip_public"} {
		if s := c.snips[name]; s != nil && !slices.Contains(s.lines(), cookieStrip) {
			bad("guard contract %d: %s does not delete the session cookie under both names", v, name)
		}
	}
	for _, guard := range guards {
		c.snips[guard].walk(func(n *caddyNode) {
			if strings.HasPrefix(n.line, "reverse_proxy ") && !slices.Contains(n.lines(), "import strip_auth_cookie") {
				bad("guard contract %d: (%s) line %d passes the session cookie to its upstream", v, guard, n.at)
			}
		})
	}
	return problems
}

// Every catalogue this repository ships declares a guard contract on its
// first line, keeps every line of that version, and is rendered beside
// manifests that declare the same number, so the number cannot claim lines
// the catalogue lacks.
func TestCaddyCataloguesKeepTheirGuardContract(t *testing.T) {
	for path, manifests := range contractCatalogues {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		n, err := declaredContract(string(raw))
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		for _, p := range contractProblems(string(raw), n) {
			t.Errorf("%s: %s", path, p)
		}
		for _, m := range manifests {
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

// inSnippet makes one replacement of old by new inside the snippet or site
// that opens with header, and fails the test if there is none.
func inSnippet(t *testing.T, text, header, old, new string) string {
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

// The check fails for a catalogue without any one line of the versions it
// declares, or with one in the wrong place. Each line that guard contract 1
// names, deleted from a copy of deploy/auth.caddy wherever it occurs, is
// reported; so is each single change below to one gate or guard, and a
// strip hidden in a block that may never run. So is a marker that is
// missing, not first, or a version the test does not define.
func TestGuardContractCheckFindsEachMissingLine(t *testing.T) {
	raw, err := os.ReadFile("deploy/auth.caddy")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if p := contractProblems(text, 1); len(p) != 0 {
		t.Fatalf("deploy/auth.caddy fails before any line is deleted: %q", p)
	}
	c := guardContracts[1]
	var lines []string
	for _, h := range c.clientStrips {
		lines = append(lines, "request_header -"+h)
	}
	lines = append(lines, c.gateSends...)
	lines = append(lines, c.personGateSends...)
	for _, h := range c.admissionCopies {
		lines = append(lines, "request_header "+h+" {http.reverse_proxy.header."+h+"}")
	}
	for _, h := range c.publicStrips {
		lines = append(lines, "header_up -"+h)
	}
	lines = append(lines, c.authSite...)
	lines = append(lines, c.authProxy...)
	lines = append(lines, cookieStrip, cookieAdd, cookiePlain, cookieSecure, readerPerson,
		"import strip_auth_cookie", "import strip_client_identity")
	for _, line := range lines {
		var kept []string
		for _, l := range strings.Split(text, "\n") {
			if strings.TrimSpace(l) != line {
				kept = append(kept, l)
			}
		}
		if len(kept) == len(strings.Split(text, "\n")) {
			t.Errorf("deploy/auth.caddy has no line %q", line)
			continue
		}
		if p := contractProblems(strings.Join(kept, "\n"), 1); len(p) == 0 {
			t.Errorf("without %q the catalogue still passes guard contract 1", line)
		}
	}

	// One change at one place.
	for _, e := range []struct{ name, header, old, new string }{
		{"one gate without rewrite /verify", "(auth_gate_static) {", "\t\trewrite /verify\n", ""},
		{"one gate without method GET", "(auth_gate_role) {", "\t\tmethod GET\n", ""},
		{"a second status on an admission", "(auth_gate_role) {", "@allowed status 2xx", "@allowed status 2xx 3xx"},
		{"an admission on any status", "(auth_gate_static) {", "@allowed status 2xx", "@allowed status 4xx"},
		{"a renewed admission on another status", "(auth_gate_role) {", "\t\t\tstatus 2xx\n", "\t\t\tstatus 3xx\n"},
		{"a bare handle_response", "(auth_gate_role) {", "handle_response @allowed {", "handle_response {"},
		{"a person admission without the person", "(auth_gate_person) {", "@allowed {\n\t\t\tstatus 2xx\n\t\t\theader Remote-Reader person\n", "@allowed {\n\t\t\tstatus 2xx\n"},
		{"a renewed person admission without the person", "(auth_gate_person) {", "\t\t\theader Remote-Reader person\n", ""},
		{"a gate asking a fixed upstream", "(auth_gate_static) {", "reverse_proxy {vars.scaffold_gateway} {", "reverse_proxy auth:8080 {"},
		{"role_redir outside a route", "(role_redir) {", "\troute {", "\thandle {"},
		{"role outside a route", "(role) {", "\troute {", "\thandle {"},
		{"the person guard on another gate", "(role_gate_person) {", "import auth_gate_person", "import auth_gate_static"},
		{"the role guard without strip_client_identity", "(role) {", "\t\timport strip_client_identity\n", ""},
	} {
		if p := contractProblems(inSnippet(t, text, e.header, e.old, e.new), 1); len(p) == 0 {
			t.Errorf("%s: the catalogue still passes guard contract 1", e.name)
		}
	}

	// A strip after the gate runs too late to count.
	late := inSnippet(t, text, "(role) {", "\t\timport strip_client_identity\n", "")
	late = inSnippet(t, late, "(role) {", "\t\treverse_proxy {args[2]} {", "\t\timport strip_client_identity\n\t\treverse_proxy {args[2]} {")
	if p := contractProblems(late, 1); len(p) == 0 {
		t.Error("strip_client_identity after the gate still counts for the role guard")
	}

	// A strip counts only at the top of the guard's route. The role guard's
	// strips written out passes; the same with one strip inside a handle
	// that may never match does not.
	var flat, hidden strings.Builder
	for _, h := range c.clientStrips {
		if h != "Remote-Tenant" {
			flat.WriteString("\t\trequest_header -" + h + "\n")
		}
	}
	hidden.WriteString(flat.String())
	flat.WriteString("\t\trequest_header -Remote-Tenant\n")
	hidden.WriteString("\t\thandle /never {\n\t\t\trequest_header -Remote-Tenant\n\t\t}\n")
	if p := contractProblems(inSnippet(t, text, "(role) {", "\t\timport strip_client_identity\n", flat.String()), 1); len(p) != 0 {
		t.Errorf("the role guard's strips written out at the top of its route fail: %q", p)
	}
	if p := contractProblems(inSnippet(t, text, "(role) {", "\t\timport strip_client_identity\n", hidden.String()), 1); len(p) == 0 {
		t.Error("a strip inside handle /never still counts for the role guard")
	}

	body := strings.SplitN(text, "\n", 2)[1]
	for name, bad := range map[string]string{
		"no marker":           body,
		"the marker second":   "#\n" + text,
		"an undefined number": contractMarker + strconv.Itoa(len(guardContracts)) + "\n" + body,
		"zero":                contractMarker + "0\n" + body,
		"a leading zero":      contractMarker + "01\n" + body,
	} {
		if _, err := declaredContract(bad); err == nil {
			t.Errorf("%s: the marker is accepted", name)
		}
	}
}
