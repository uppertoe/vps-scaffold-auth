//go:build demo

package demo

import (
	"slices"
	"testing"
)

// The list is exactly these two, so that serving any other domain is a
// reviewed change.
func TestDomainsAreExactlyTheList(t *testing.T) {
	if !slices.Equal(Domains, []string{"backbar.run", "demo.test"}) {
		t.Fatalf("Domains = %v, want exactly backbar.run and demo.test", Domains)
	}
	for _, d := range []string{"backbar.run", "demo.test"} {
		if err := CheckDomain(d); err != nil {
			t.Errorf("CheckDomain(%q): %v", d, err)
		}
	}
	for _, d := range []string{"", "example.com", "department.example.org", "BACKBAR.RUN", "backbar.run.", "www.backbar.run", "evilbackbar.run", "test", "localhost"} {
		if CheckDomain(d) == nil {
			t.Errorf("CheckDomain(%q) passed", d)
		}
	}
}

func TestUnderIsOnALabelBoundary(t *testing.T) {
	for host, want := range map[string]bool{
		"backbar.run": true, "auth.backbar.run": true, "a.b.backbar.run": true, "AUTH.backbar.run": false,
		"evilbackbar.run": false, "backbar.run.evil.example": false, "run": false, "": false,
		"evil.com;x.backbar.run": false, "evil.com,x.backbar.run": false, "backbar.run.": false, "a..backbar.run": false,
		"wwẉ.backbar.run": false, "-a.backbar.run": false,
	} {
		if got := Under(host, "backbar.run"); got != want {
			t.Errorf("Under(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestCheckFrameOrigin(t *testing.T) {
	for _, ok := range []string{"https://backbar.run", "https://www.backbar.run", "https://front.desk.backbar.run"} {
		if err := CheckFrameOrigin(ok, "backbar.run"); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "*", "https://*", "https://*.backbar.run", "http://www.backbar.run", "https://www.backbar.run/",
		"https://www.backbar.run/x", "https://www.backbar.run:8443", "https://u@www.backbar.run",
		"https://www.backbar.run?x", "https://www.backbar.run#x", "https://evilbackbar.run", "https://www.demo.test",
		"https://www.example.com", "https://WWW.backbar.run", "www.backbar.run", "https://www.backbar.run https://evil.example",
		"'self'", "https://www.backbar.run%2fevil.example",
		// Separators that url.Parse keeps in a host and that would end a
		// source in frame-ancestors.
		"https://evil.com;x.backbar.run", "https://evil.com,x.backbar.run", "https://evil.com'x.backbar.run",
		`https://evil.com"x.backbar.run`, "https://evil.com;frame-ancestors *;x.backbar.run",
		// A query or fragment, even empty, a trailing dot, and a host that
		// is not ASCII.
		"https://www.backbar.run?", "https://www.backbar.run#", "https://www.backbar.run.", "https://wwẉ.backbar.run",
		"https://xn--.backbar.run", "https://-www.backbar.run", "https://www..backbar.run",
		// A scheme in capitals, which url.Parse lowers, would not be the
		// origin a browser sends.
		"HTTPS://www.backbar.run", "Https://www.backbar.run",
	} {
		if CheckFrameOrigin(bad, "backbar.run") == nil {
			t.Errorf("%q passed", bad)
		}
	}
}
