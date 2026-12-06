package server

import (
	"strings"
	"testing"
)

// Every text response names its character set (ASVS V4.1.1), so that no
// browser or proxy guesses one. The sweep covers the liveness probe, the
// public pages and scripts, an http.Error refusal, and the admin pages, JSON
// and script.
func TestTextResponsesNameCharset(t *testing.T) {
	srv, sender := testServer(t)
	anon := newClient(t, srv.Handler())
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)

	check := func(who string, c *client, paths []string) {
		t.Helper()
		for _, p := range paths {
			rec := c.get(p, nil)
			ct := rec.Header().Get("Content-Type")
			if ct == "" && rec.Body.Len() > 0 {
				t.Errorf("%s %s: a %d response with a body has no Content-Type", who, p, rec.Code)
				continue
			}
			if strings.HasPrefix(ct, "text/") && !strings.Contains(strings.ToLower(ct), "charset=utf-8") {
				t.Errorf("%s %s: Content-Type = %q, want a charset=utf-8", who, p, ct)
			}
		}
	}
	check("anonymous", anon, []string{
		"/healthz", "/login", "/denied", "/welcome", "/code.js", "/pow-worker.js",
		"/passkey.js", "/totp", "/logout", "/no-such-page", "/admin/search.json?q=x",
	})
	check("admin", admin, []string{
		"/admin/", "/admin/search.json?q=fell", searchScriptSrc(), "/sessions", "/passkeys",
	})

	if ct := anon.get("/healthz", nil).Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("/healthz Content-Type = %q", ct)
	}
}
