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

// guardContractLines are the lines one version of the guard contract adds to
// the versions before it. A catalogue that declares version N on its first
// line (# guard-contract: N) keeps the lines of every version up to N, and
// may keep more. A new version is defined by appending its lines to
// guardContracts; the gateway relies on it only once guardContractMin
// (internal/server/guard_contract.go) is raised, in a later release.
type guardContractLines struct {
	// clientStrips are the headers every guard deletes from the client's
	// request before it asks the gateway: by importing
	// strip_client_identity before its gate, or by its own request_header
	// lines.
	clientStrips []string
	// gateSends are the lines every gate (a snippet that rewrites to
	// /verify) sends the gateway.
	gateSends []string
	// personGateSends are the lines the gate that role_gate_person imports
	// also sends.
	personGateSends []string
	// admissionCopies are the headers every admission (each handle_response
	// of a gate) copies from the gateway's answer to the app's request.
	admissionCopies []string
	// publicStrips are the headers strip_public deletes on a public route.
	publicStrips []string
	// cookies is true for the version that brought the session cookie
	// rules: every admission that a renewed cookie matches, under either
	// name, adds it to the browser's response; strip_auth_cookie and
	// strip_public delete the session cookie under both names; and every
	// guard with an upstream imports strip_auth_cookie into its proxy.
	cookies bool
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
		gateSends: []string{"method GET", "header_up X-Forwarded-Method {method}", "header_up X-Forwarded-Uri {uri}",
			`header_up X-Auth-App "{args[0]}"`, `header_up X-Auth-Role "{args[1]}"`},
		personGateSends: []string{"header_up X-Auth-Require person"},
		admissionCopies: []string{"Remote-User", "Remote-Email", "Remote-Roles", "Remote-Assertion"},
		publicStrips: []string{"Remote-User", "Remote-Email", "Remote-Groups", "Remote-Roles", "Remote-Reader", "Remote-Assertion",
			"Remote-Name", "X-Reader", "X-Auth-App", "X-Auth-Role", "X-Auth-Require", "Remote-Tenant"},
		cookies: true,
	},
}

// The catalogues this repository ships, each with the manifests that are
// rendered or written beside it. e2e/Caddyfile and the app kit's kitgate
// import deploy/auth.caddy unchanged, so it is their catalogue too.
var contractCatalogues = map[string][]string{
	"deploy/auth.caddy":           {"e2e/app-roles.tsv", "deploy/app-roles.sample.tsv"},
	"deploy/standalone/Caddyfile": {"deploy/standalone/app-roles.tsv"},
}

const (
	contractMarker = "# guard-contract: "
	cookieStrip    = `header_up Cookie "(^|;\s*)(__Secure-)?vps_auth_session=[^;]*" ""`
	cookieAdd      = "header +Set-Cookie {http.reverse_proxy.header.Set-Cookie}"
	cookiePlain    = "header Set-Cookie vps_auth_session=*"
	cookieSecure   = "header Set-Cookie __Secure-vps_auth_session=*"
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

// snippets returns each top-level snippet of the catalogue, (name) { ... },
// by name, as its lines trimmed.
func snippets(text string) map[string][]string {
	lines := strings.Split(text, "\n")
	out := map[string][]string{}
	for i, l := range lines {
		if name, ok := strings.CutSuffix(l, ") {"); ok && strings.HasPrefix(name, "(") {
			var b []string
			for _, s := range block(lines, i) {
				b = append(b, strings.TrimSpace(s))
			}
			out[strings.TrimPrefix(name, "(")] = b
		}
	}
	return out
}

// contractProblems lists each line of guard contract n, and of the versions
// before it, that the catalogue text does not keep.
func contractProblems(text string, n int) []string {
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	snips := snippets(text)
	for _, name := range []string{"strip_client_identity", "strip_auth_cookie", "strip_public"} {
		if snips[name] == nil {
			bad("there is no (%s) snippet", name)
		}
	}
	var gates, guards []string
	for name, b := range snips {
		if slices.Contains(b, "rewrite /verify") {
			gates = append(gates, name)
		}
	}
	for name, b := range snips {
		for _, g := range gates {
			if slices.ContainsFunc(b, func(s string) bool { return strings.HasPrefix(s, "import "+g+" ") }) {
				guards = append(guards, name)
				break
			}
		}
	}
	slices.Sort(gates)
	slices.Sort(guards)
	if len(gates) == 0 || len(guards) == 0 {
		bad("found %d gates and %d guards; the test no longer reads the catalogue", len(gates), len(guards))
	}
	// The gate the person guard imports.
	personGate := ""
	for _, s := range snips["role_gate_person"] {
		for _, g := range gates {
			if strings.HasPrefix(s, "import "+g+" ") {
				personGate = g
			}
		}
	}
	if snips["role_gate_person"] != nil && personGate == "" {
		bad("role_gate_person imports no gate")
	}

	for v := 1; v <= n; v++ {
		c := guardContracts[v]
		for _, guard := range guards {
			deleted := map[string]bool{}
			for _, s := range snips[guard] {
				if slices.ContainsFunc(gates, func(g string) bool { return strings.HasPrefix(s, "import "+g+" ") }) {
					break
				}
				if s == "import strip_client_identity" {
					for _, t := range snips["strip_client_identity"] {
						if h, ok := strings.CutPrefix(t, "request_header -"); ok {
							deleted[h] = true
						}
					}
				}
				if h, ok := strings.CutPrefix(s, "request_header -"); ok {
					deleted[h] = true
				}
			}
			for _, h := range c.clientStrips {
				if !deleted[h] {
					bad("guard contract %d: (%s) does not delete a client's %s before its gate", v, guard, h)
				}
			}
		}
		for _, gate := range gates {
			for _, line := range c.gateSends {
				if !slices.Contains(snips[gate], line) {
					bad("guard contract %d: (%s) does not send %s", v, gate, line)
				}
			}
			admissions := 0
			for i, s := range snips[gate] {
				if !strings.HasPrefix(s, "handle_response ") {
					continue
				}
				admissions++
				b := block(snips[gate], i)
				for _, h := range c.admissionCopies {
					if !slices.Contains(b, "request_header "+h+" {http.reverse_proxy.header."+h+"}") {
						bad("guard contract %d: an admission in (%s) does not copy %s", v, gate, h)
					}
				}
			}
			if admissions == 0 {
				bad("guard contract %d: (%s) admits nobody", v, gate)
			}
		}
		if personGate != "" {
			for _, line := range c.personGateSends {
				if !slices.Contains(snips[personGate], line) {
					bad("guard contract %d: (%s), the person gate, does not send %s", v, personGate, line)
				}
			}
		}
		for _, h := range c.publicStrips {
			if !slices.Contains(snips["strip_public"], "header_up -"+h) {
				bad("guard contract %d: strip_public does not delete a client's %s", v, h)
			}
		}
		if c.cookies {
			problems = append(problems, cookieProblems(v, snips, gates, guards)...)
		}
	}
	return problems
}

// cookieProblems checks the session cookie rules of guard contract v.
func cookieProblems(v int, snips map[string][]string, gates, guards []string) []string {
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	for _, name := range []string{"strip_auth_cookie", "strip_public"} {
		if !slices.Contains(snips[name], cookieStrip) {
			bad("guard contract %d: %s does not delete the session cookie under both names", v, name)
		}
	}
	for _, guard := range guards {
		for i, s := range snips[guard] {
			if strings.HasPrefix(s, "reverse_proxy {args[") && !slices.Contains(block(snips[guard], i), "import strip_auth_cookie") {
				bad("guard contract %d: (%s) passes the session cookie to its upstream", v, guard)
			}
		}
	}
	for _, gate := range gates {
		b := snips[gate]
		renewed := false
		for i, s := range b {
			name, ok := strings.CutPrefix(s, "handle_response ")
			if !ok || !slices.Contains(block(b, i), cookieAdd) {
				continue
			}
			name = strings.TrimSuffix(name, " {")
			j := slices.Index(b, name+" {")
			if j < 0 || !slices.Contains(block(b, j), cookiePlain) || !slices.Contains(block(b, j), cookieSecure) {
				bad("guard contract %d: (%s) adds a renewed cookie that %s does not match under both names", v, gate, name)
				continue
			}
			renewed = true
		}
		if !renewed {
			bad("guard contract %d: (%s) never passes a renewed session cookie to the browser", v, gate)
		}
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

// The check fails for a catalogue without any one line of the versions it
// declares: each line that guard contract 1 names, deleted from a copy of
// deploy/auth.caddy wherever it occurs, is reported. So is a marker that is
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
	lines = append(lines, cookieStrip, cookieAdd, cookiePlain, cookieSecure, "import strip_auth_cookie", "import strip_client_identity")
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
