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
// strips, and in strip_public. The e2e test proves the chain; this catches a
// guard added later that misses a line.
func TestCaddyCataloguesCarryTheAssertion(t *testing.T) {
	const copyLine = "request_header Remote-Assertion {http.reverse_proxy.header.Remote-Assertion}"
	for _, path := range []string{"deploy/auth.caddy", "deploy/standalone/Caddyfile"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		copies, strips := 0, 0
		var sawClient, sawPublic bool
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
				}
			case s == "request_header -X-Auth-App":
				// A guard's own strips, which only the guard snippets write.
				strips++
				if !has(lines[max(0, i-3):min(len(lines), i+4)], "request_header -Remote-Assertion") {
					t.Errorf("%s:%d: a guard's own strips keep a client's Remote-Assertion", path, i+1)
				}
			case s == "(strip_client_identity) {":
				sawClient = true
				if !has(block(lines, i), "request_header -Remote-Assertion") {
					t.Errorf("%s: strip_client_identity keeps a client's Remote-Assertion", path)
				}
			case s == "(strip_public) {":
				sawPublic = true
				if !has(block(lines, i), "header_up -Remote-Assertion") {
					t.Errorf("%s: strip_public keeps a client's Remote-Assertion", path)
				}
			}
		}
		if copies == 0 || strips == 0 || !sawClient || !sawPublic {
			t.Errorf("%s: found %d copies, %d guard strips, strip_client_identity %v, strip_public %v; the test no longer reads the file", path, copies, strips, sawClient, sawPublic)
		}
	}
}
