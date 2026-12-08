package main

import (
	"os"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/guardcontract"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
)

// The guard contract's allowlist and its check are in internal/guardcontract,
// which the binary's -check-guards also runs. These tests hold the
// catalogues this repository ships to it, and replay every change a review
// found against a copy of deploy/auth.caddy.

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
		n, err := guardcontract.Declared(string(raw))
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		for _, p := range guardcontract.Problems(string(raw), n, c.snippets) {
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
	if p := guardcontract.Problems(text, 3, snips); len(p) != 0 {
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
		{"a strip dropped", "(strip_client_identity) {", "\trequest_header -Remote-Team\n", ""},
		// Version 3: the header's new name beside its old one.
		{"the old team strip dropped", "(strip_client_identity) {", "\trequest_header -Remote-Tenant\n", ""},
		{"the public team strip dropped", "(strip_public) {", "\theader_up -Remote-Team\n", ""},
		{"the public old team strip dropped", "(strip_public) {", "\theader_up -Remote-Tenant", ""},
		{"a public strip dropped", "(strip_public) {", "\theader_up -X-Auth-App\n", ""},
		// Version 2: the ML-DSA-87 assertion and the underscore spellings.
		{"the ML-DSA-87 strip dropped from a guard", "(role) {", "\t\trequest_header -Remote-Assertion-ML-DSA-87\n", ""},
		{"the ML-DSA-87 strip dropped", "(strip_client_identity) {", "\trequest_header -Remote-Assertion-ML-DSA-87\n", ""},
		{"the public ML-DSA-87 strip dropped", "(strip_public) {", "\theader_up -Remote-Assertion-ML-DSA-87\n", ""},
		{"the underscore strip dropped", "(strip_client_identity) {", "\trequest_header -*_*", ""},
		{"the public underscore strip dropped", "(strip_public) {", "\theader_up -*_*\n", ""},
		{"the dot strip dropped", "(strip_client_identity) {", "\trequest_header -*.*", ""},
		{"the public dot strip dropped", "(strip_public) {", "\theader_up -*.*\n", ""},
		{"the dot strip dropped from a guard", "(role_redir) {", "\t\trequest_header -*.*\n", ""},
		{"the underscore strip narrowed", "(role_gate) {", "\t\trequest_header -*_*\n", "\t\trequest_header -Remote_*\n"},
		{"the ML-DSA-87 copy dropped", gateRole, "\t\t\trequest_header Remote-Assertion-ML-DSA-87 {http.reverse_proxy.header.Remote-Assertion-Ml-Dsa-87}\n\t\t}\n\t}", "\t\t}\n\t}"},
		{"the ML-DSA-87 copy mis-spelt", gatePerson, "header.Remote-Assertion-Ml-Dsa-87}", "header.Remote-Assertion-ML-DSA-87}"},
		{"a cookie strip changed", "(strip_auth_cookie) {", `(__Secure-)?`, ""},
		// The auth site.
		{"no log_skip", site, "\tlog_skip @breakglass\n", ""},
		{"no 404 for /verify", site, "\trespond @internal 404\n", ""},
		{"a second 404 line", site, "\trespond @internal 404\n", "\trespond @internal 404\n\trespond @internal 404\n"},
		{"no X-Forwarded-For overwrite", site, "\t\theader_up X-Forwarded-For {http.request.remote.host}\n", ""},
		{"a duplicate X-Forwarded-For", site, "\t\theader_up X-Forwarded-For {http.request.remote.host}\n", "\t\theader_up X-Forwarded-For {http.request.remote.host}\n\t\theader_up X-Forwarded-For {http.request.header.X-Forwarded-For}\n"},
		{"another X-Forwarded-For", site, "\t\theader_up X-Forwarded-For {http.request.remote.host}\n", "\t\theader_up X-Forwarded-For {http.request.remote.host}\n\t\theader_up +X-Forwarded-For 10.0.0.1\n"},
	} {
		if p := guardcontract.Problems(inBlock(t, text, e.header, e.old, e.new), 3, snips); len(p) == 0 {
			t.Errorf("%s: the catalogue still passes guard contract 3", e.name)
		}
	}

	// A snippet defined twice, the second with a forged header, is refused.
	twice := text + "\n(role_redir) {\n\troute {\n\t\tredir https://example.org\n\t}\n}\n"
	if p := guardcontract.Problems(twice, 3, snips); len(p) == 0 {
		t.Error("a second (role_redir) still passes guard contract 3")
	}

	// Changes Caddy reads the same pass: other indentation and spacing, a
	// trailing comment, blank lines, and a server's own snippet under
	// another name.
	same := inBlock(t, text, gateRole, "\t\tmethod GET\n", "  method   GET # always GET\n\n")
	same += "\n(open_icons) {\n\theader Cache-Control \"public, max-age=86400\"\n}\n"
	if p := guardcontract.Problems(same, 3, snips); len(p) != 0 {
		t.Errorf("changes Caddy reads the same fail: %q", p)
	}

	body := strings.SplitN(text, "\n", 2)[1]
	for name, bad := range map[string]string{
		"no marker":           body,
		"the marker second":   "#\n" + text,
		"an undefined number": guardcontract.Marker + "999\n" + body,
		"zero":                guardcontract.Marker + "0\n" + body,
		"a leading zero":      guardcontract.Marker + "01\n" + body,
	} {
		if _, err := guardcontract.Declared(bad); err == nil {
			t.Errorf("%s: the marker is accepted", name)
		}
	}
}
