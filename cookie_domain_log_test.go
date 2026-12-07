//go:build !demo

package main

import (
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
)

const cookieDomainMsg = "COOKIE_DOMAIN is not set, so the session cookie is sent to every host under this domain"

// cookieDomainLines is each record of the cookie domain notice.
func cookieDomainLines(t *testing.T, logs *proclogtest.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, m := range logs.Records(t) {
		if m["msg"] == cookieDomainMsg {
			out = append(out, m)
		}
	}
	return out
}

// With COOKIE_DOMAIN unset, the start and -check-config each write one INFO
// line naming the domain the session cookie covers; with it set, neither
// writes the line.
func TestCookieDomainIsNamedWhenUnset(t *testing.T) {
	for _, set := range []bool{false, true} {
		checkEnv(t)
		t.Setenv("COOKIE_DOMAIN", "")
		want := ".example.com"
		if set {
			t.Setenv("COOKIE_DOMAIN", ".app.example.com")
		}

		// The start: run logs it straight after config.Load.
		logs := proclogtest.Capture(t)
		cfg, err := config.Load()
		if err != nil {
			t.Fatal(err)
		}
		logCookieDomain(cfg)
		lines := cookieDomainLines(t, logs)
		if set {
			if len(lines) != 0 {
				t.Errorf("COOKIE_DOMAIN set: the start logged %v", lines)
			}
		} else if len(lines) != 1 || lines[0]["level"] != "INFO" || lines[0]["cookie_domain"] != want {
			t.Errorf("COOKIE_DOMAIN unset: the start logged %v, want one INFO line naming %s", lines, want)
		}

		// -check-config.
		logs.Reset()
		if code, out, errOut := runCheck(t); code != 0 {
			t.Fatalf("-check-config = %d\n%s%s", code, out, errOut)
		}
		lines = cookieDomainLines(t, logs)
		if set {
			if len(lines) != 0 {
				t.Errorf("COOKIE_DOMAIN set: -check-config logged %v", lines)
			}
		} else if len(lines) != 1 || lines[0]["level"] != "INFO" || lines[0]["cookie_domain"] != want {
			t.Errorf("COOKIE_DOMAIN unset: -check-config logged %v, want one INFO line naming %s", lines, want)
		}
	}
}
