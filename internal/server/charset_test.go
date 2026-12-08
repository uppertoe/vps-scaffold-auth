package server

import (
	"context"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Every text response names its character set (ASVS V4.1.1), so that no
// browser or proxy guesses one. The sweep covers the liveness probe, the
// public pages and scripts, an http.Error refusal, the admin pages, JSON and
// script, and the SVGs, which are XML text: a card drawing and an uploaded
// SVG logo.
func TestTextResponsesNameCharset(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	if err := srv.store.SetBrandingImage(context.Background(), store.BrandingLogo, []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/></svg>`), "image/svg+xml"); err != nil {
		t.Fatal(err)
	}
	srv.forgetBranding()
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
			if (strings.HasPrefix(ct, "text/") || strings.HasPrefix(ct, "image/svg+xml")) && !strings.Contains(strings.ToLower(ct), "charset=utf-8") {
				t.Errorf("%s %s: Content-Type = %q, want a charset=utf-8", who, p, ct)
			}
		}
	}
	check("anonymous", anon, []string{
		"/healthz", "/login", "/denied", "/welcome", "/code.js", "/pow-worker.js",
		"/passkey.js", "/totp", "/logout", "/no-such-page", "/admin/search.json?q=x",
	})
	for who, c := range map[string]*client{"anonymous": anon, "admin": admin} {
		for _, p := range []string{"/logo.img", "/admin/break/preview.svg"} {
			if p == "/admin/break/preview.svg" && who == "anonymous" {
				continue
			}
			rec := c.get(p, nil)
			if ct := rec.Header().Get("Content-Type"); rec.Code != 200 || ct != svgContentType {
				t.Errorf("%s %s = %d, Content-Type %q, want %q", who, p, rec.Code, ct, svgContentType)
			}
		}
	}
	check("admin", admin, []string{
		"/admin/", "/admin/search.json?q=fell", searchScriptSrc(), "/sessions", "/passkeys",
	})

	if ct := anon.get("/healthz", nil).Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("/healthz Content-Type = %q", ct)
	}
}
