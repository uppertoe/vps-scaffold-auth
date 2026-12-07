package main

import (
	"os"
	"strings"
	"testing"
)

// block returns the lines of the block opened on lines[i], up to its closing
// brace, counting braces.
func block(lines []string, i int) []string {
	depth := 0
	for j := i; j < len(lines); j++ {
		depth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
		if depth == 0 {
			return lines[i : j+1]
		}
	}
	return lines[i:]
}

func has(lines []string, want string) bool {
	for _, l := range lines {
		if strings.TrimSpace(l) == want {
			return true
		}
	}
	return false
}

// Every guard in the shipped catalogues passes the gateway's assertion to the
// app wherever it passes Remote-User, and deletes a client's copy wherever it
// deletes a client's identity: in strip_client_identity, in each guard's own
// strips, and in strip_public. A client's copy of the ML-DSA-87 assertion
// (contract version 2) is deleted in the same places, whether or not the
// gateway signs one. The e2e test proves the chain; this catches a guard
// added later that misses a line.
func TestCaddyCataloguesCarryTheAssertion(t *testing.T) {
	const copyLine = "request_header Remote-Assertion {http.reverse_proxy.header.Remote-Assertion}"
	// Caddy's response-header placeholder matches Go's canonical form of the
	// name alone, so the ML-DSA-87 copy must spell it that way.
	const copyLineMLDSA = "request_header Remote-Assertion-ML-DSA-87 {http.reverse_proxy.header.Remote-Assertion-Ml-Dsa-87}"
	stripped := []string{"Remote-Assertion", "Remote-Assertion-ML-DSA-87"}
	for _, path := range []string{"deploy/auth.caddy", "deploy/standalone/Caddyfile"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		copies, strips := 0, 0
		var sawClient, sawPublic bool
		// strip_client_identity also deletes X-Auth-App, as a second layer;
		// its own check is below, so its lines are not taken for a guard's.
		inClient := map[int]bool{}
		for i, l := range lines {
			if strings.TrimSpace(l) == "(strip_client_identity) {" {
				for j := i; j < len(lines) && strings.TrimSpace(lines[j]) != "}"; j++ {
					inClient[j] = true
				}
			}
		}
		for i, l := range lines {
			s := strings.TrimSpace(l)
			switch {
			case strings.HasPrefix(s, "handle_response "):
				b := block(lines, i)
				if has(b, "request_header Remote-User {http.reverse_proxy.header.Remote-User}") {
					copies++
					if !has(b, copyLine) {
						t.Errorf("%s:%d: a handle_response copies Remote-User but not Remote-Assertion", path, i+1)
					}
					if !has(b, copyLineMLDSA) {
						t.Errorf("%s:%d: a handle_response copies Remote-User but not Remote-Assertion-ML-DSA-87 under its canonical name", path, i+1)
					}
				}
			case s == "request_header -X-Auth-App" && !inClient[i]:
				// A guard's own strips, which only the guard snippets write.
				strips++
				for _, h := range stripped {
					if !has(lines[max(0, i-3):min(len(lines), i+5)], "request_header -"+h) {
						t.Errorf("%s:%d: a guard's own strips keep a client's %s", path, i+1, h)
					}
				}
			case s == "(strip_client_identity) {":
				sawClient = true
				for _, h := range stripped {
					if !has(block(lines, i), "request_header -"+h) {
						t.Errorf("%s: strip_client_identity keeps a client's %s", path, h)
					}
				}
			case s == "(strip_public) {":
				sawPublic = true
				for _, h := range stripped {
					if !has(block(lines, i), "header_up -"+h) {
						t.Errorf("%s: strip_public keeps a client's %s", path, h)
					}
				}
			}
		}
		if copies == 0 || strips == 0 || !sawClient || !sawPublic {
			t.Errorf("%s: found %d copies, %d guard strips, strip_client_identity %v, strip_public %v; the test no longer reads the file", path, copies, strips, sawClient, sawPublic)
		}
	}
}

// Every guard in the shipped catalogues copies a renewed session cookie to
// the browser under either name, and every strip removes the session cookie
// under either name: __Secure-vps_auth_session under TLS, vps_auth_session
// without it and from the release before the prefix. A catalogue that knew
// only the plain name would drop every renewal under TLS, so sessions would
// end at their first expiry, and would pass the __Secure- cookie, an
// estate-wide credential, to every app. The e2e test proves the chain; this
// catches a matcher or strip added later that names one.
func TestCaddyCataloguesKnowBothSessionNames(t *testing.T) {
	const (
		plainMatch  = "header Set-Cookie vps_auth_session=*"
		secureMatch = "header Set-Cookie __Secure-vps_auth_session=*"
		strip       = `header_up Cookie "(^|;\s*)(__Secure-)?vps_auth_session=[^;]*" ""`
	)
	for _, path := range []string{"deploy/auth.caddy", "deploy/standalone/Caddyfile"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		matchers, strips := 0, 0
		for i, l := range lines {
			s := strings.TrimSpace(l)
			switch {
			case strings.HasPrefix(s, "header Set-Cookie "):
				matchers++
				if s != plainMatch && s != secureMatch {
					t.Errorf("%s:%d: a Set-Cookie matcher for neither session name: %s", path, i+1, s)
				}
				other := secureMatch
				if s == secureMatch {
					other = plainMatch
				}
				if !has(lines[max(0, i-1):min(len(lines), i+2)], other) {
					t.Errorf("%s:%d: %q without %q beside it", path, i+1, s, other)
				}
			case strings.HasPrefix(s, "header_up Cookie "):
				strips++
				if s != strip {
					t.Errorf("%s:%d: a session cookie strip that is not %s: %s", path, i+1, strip, s)
				}
			case strings.Contains(s, "vps_auth_session") && !strings.HasPrefix(s, "#"):
				t.Errorf("%s:%d: the session cookie named outside a matcher or strip: %s", path, i+1, s)
			}
		}
		if matchers == 0 || strips < 2 {
			t.Errorf("%s: found %d matchers and %d strips; the test no longer reads the file", path, matchers, strips)
		}
	}
}
