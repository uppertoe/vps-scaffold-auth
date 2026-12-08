package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Every response keeps out of another page's frame (ASVS V3.4.6), the
// responses that replace the site-wide policy included: the stored logos,
// the QR code, the card and design drawings, the card logo on the scan page
// and the proof-of-work worker.
func TestEveryPolicyForbidsFraming(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardsAdmin(t)
	ctx := context.Background()
	id, _ := newCard(t, srv, c, "Assembly Lab 1", "/")
	d := firstDesign(t, srv)
	d.LogoSource, d.LogoMode = store.DesignLogoOwn, store.DesignLogoPanel
	d.Logo, d.LogoType = testPNG(t, 40, 20, false, 7), "image/png"
	if err := srv.store.SaveCardDesign(ctx, d, true); err != nil {
		t.Fatal(err)
	}
	logo := testPNG(t, 24, 24, false, 3)
	if err := srv.store.SetBrandingImage(ctx, store.BrandingLogo, logo, "image/png"); err != nil {
		t.Fatal(err)
	}
	forgetCardLogos(srv)
	srv.forgetBranding()
	sid, did := strconv.FormatInt(id, 10), strconv.FormatInt(d.ID, 10)
	anon := newClient(t, srv.Handler())
	for _, tc := range []struct {
		c    *client
		path string
		hdr  map[string]string
		code int
	}{
		{anon, "/login", nil, http.StatusOK},
		{anon, "/logo.img", nil, http.StatusOK},
		{anon, "/logo.img", map[string]string{"If-None-Match": `"` + logoVersion(logo) + `"`}, http.StatusNotModified},
		{anon, "/favicon.ico", nil, http.StatusOK},
		{anon, "/card-logo/" + did, nil, http.StatusOK},
		{anon, "/pow-worker.js", nil, http.StatusOK},
		{c, "/admin/branding/logo/img", nil, http.StatusOK},
		{c, "/admin/break/" + sid + "/qr.png", nil, http.StatusOK},
		{c, "/admin/break/" + sid + "/pdf", nil, http.StatusOK},
		{c, "/admin/break/" + sid + "/card.svg", nil, http.StatusOK},
		{c, "/admin/break/preview.svg?design=" + did + "&label=X&app=Notebook", nil, http.StatusOK},
		{c, "/admin/break/designs/" + did + "/card.svg", nil, http.StatusOK},
		{c, "/admin/break/designs/preview.svg?id=" + did + "&draft=1&size=A4&name=x&steps=One", nil, http.StatusOK},
		{c, "/admin/break", nil, http.StatusOK},
	} {
		rec := tc.c.get(tc.path, tc.hdr)
		if rec.Code != tc.code {
			t.Errorf("%s = %d, want %d", tc.path, rec.Code, tc.code)
		}
		if csp := rec.Header().Values("Content-Security-Policy"); len(csp) != 1 || !strings.Contains(csp[0], "frame-ancestors 'none'") {
			t.Errorf("%s: Content-Security-Policy %q, want one policy with frame-ancestors 'none'", tc.path, csp)
		}
	}
}
