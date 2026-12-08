package server

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// scriptedSVGs are logos that would run script, or fetch from elsewhere,
// if opened as a document. Every one would draw: only CheckSVG refuses
// them.
var scriptedSVGs = map[string]string{
	"a script":         `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><script>alert(1)</script><rect width="10" height="10"/></svg>`,
	"a foreignObject":  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><foreignObject width="10" height="10"><iframe xmlns="http://www.w3.org/1999/xhtml" src="https://example.com/"/></foreignObject><rect width="10" height="10"/></svg>`,
	"an event handler": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" onload="alert(1)"><rect width="10" height="10"/></svg>`,
	"a script link":    `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10"><a xlink:href="&#106;avascript:alert(1)"><rect width="10" height="10"/></a></svg>`,
	"an external href": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><image width="10" height="10" href="https://example.com/a.png"/><rect width="10" height="10"/></svg>`,
	"an @import":       `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><style>@import "https://example.com/a.css";</style><rect width="10" height="10"/></svg>`,
}

// Each scripted SVG is refused at upload, as the site logo and as a card
// design's own logo, and nothing is stored.
func TestScriptedSVGRefusedAtUpload(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardsAdmin(t)
	ctx := context.Background()
	for name, svg := range scriptedSVGs {
		if rec := serveAs(c, uploadFile(t, "/admin/branding", csrfOf(t, c, "/admin/settings"), "logo", "logo.svg", []byte(svg))); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: site logo upload = %d, want 400", name, rec.Code)
		}
		if b, ok, _ := srv.store.GetBranding(ctx); ok && len(b.Logo) > 0 {
			t.Errorf("%s: stored as the site logo", name)
			_ = srv.store.SetBrandingImage(ctx, store.BrandingLogo, nil, "")
		}
		if rec := serveAs(c, designUpload(t, c, firstDesign(t, srv), []byte(svg))); rec.Code == http.StatusFound {
			t.Errorf("%s: design save = %d, want the form again", name, rec.Code)
		}
		if d := firstDesign(t, srv); len(d.Logo) > 0 {
			t.Errorf("%s: stored as the design's logo", name)
			d.Logo, d.LogoType, d.LogoSource = nil, "", store.DesignLogoSite
			_ = srv.store.SaveCardDesign(ctx, d, true)
		}
	}
}

// designUpload saves design d unchanged but for data uploaded as its own
// logo.
func designUpload(t *testing.T, c *client, d store.CardDesign, data []byte) *http.Request {
	t.Helper()
	did := strconv.FormatInt(d.ID, 10)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range map[string]string{"csrf": csrfOf(t, c, "/admin/break/designs/"+did), "name": d.Name, "header": d.Header, "accent": d.Accent,
		"bar1": d.Bar1, "bar2": d.Bar2, "bar3": d.Bar3, "logo_source": store.DesignLogoOwn, "logo_mode": store.DesignLogoAsIs,
		"title": d.Title, "steps": d.Steps, "size": d.Size} {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("logo", "logo.svg")
	fw.Write(data)
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/admin/break/designs/"+did+"/save", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

// A scripted SVG stored before CheckSVG refused it is never served or
// drawn: the sign-in pages show no logo and /logo.img answers 404, the
// cards' PDF, QR code and previews draw without it, and the scan page
// shows the title instead of a card logo.
func TestScriptedStoredSVGIsNeitherServedNorDrawn(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	for name, svg := range scriptedSVGs {
		t.Run(name, func(t *testing.T) {
			srv, _, c := cardsAdmin(t)
			ctx := context.Background()
			paths := renderPaths(t, srv, c)
			_, token := newCard(t, srv, c, "Assembly Lab 2", "/")
			d := firstDesign(t, srv)
			did := strconv.FormatInt(d.ID, 10)
			if err := srv.store.SetBrandingImage(ctx, store.BrandingLogo, []byte(svg), "image/svg+xml"); err != nil {
				t.Fatal(err)
			}
			srv.forgetBranding()
			forgetCardLogos(srv)
			for _, p := range paths {
				rec := serveAs(c, httptest.NewRequest(http.MethodGet, p, nil))
				if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "alert") || strings.Contains(rec.Body.String(), "example.com/a.") {
					t.Errorf("%s = %d, or it carries the logo's content", p, rec.Code)
				}
			}
			anon := newClient(t, srv.Handler())
			if rec := anon.get("/break/"+token, nil); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "/card-logo/") {
				t.Errorf("scan page = %d, logo shown = %v", rec.Code, strings.Contains(rec.Body.String(), "/card-logo/"))
			}
			if rec := anon.get("/card-logo/"+did, nil); rec.Code != http.StatusNotFound {
				t.Errorf("card logo = %d, want 404", rec.Code)
			}
			for _, p := range []string{"/logo.img", "/favicon.ico"} {
				if rec := anon.get(p, nil); rec.Code != http.StatusNotFound {
					t.Errorf("%s = %d, want 404", p, rec.Code)
				}
			}
			if rec := c.get("/admin/branding/logo/img", nil); rec.Code != http.StatusNotFound {
				t.Errorf("/admin/branding/logo/img = %d, want 404", rec.Code)
			}
			if body := anon.get("/login", nil).Body.String(); strings.Contains(body, "/logo.img") {
				t.Error("the sign-in page links the logo")
			}

			// The same logo stored as the design's own draws nowhere either.
			d.LogoSource, d.LogoMode, d.Logo, d.LogoType = store.DesignLogoOwn, store.DesignLogoPanel, []byte(svg), "image/svg+xml"
			if err := srv.store.SaveCardDesign(ctx, d, true); err != nil {
				t.Fatal(err)
			}
			forgetCardLogos(srv)
			if rec := anon.get("/card-logo/"+did, nil); rec.Code != http.StatusNotFound {
				t.Errorf("design's own logo: card logo = %d, want 404", rec.Code)
			}
			if rec := anon.get("/break/"+token, nil); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "/card-logo/") {
				t.Errorf("design's own logo: scan page = %d", rec.Code)
			}
			for _, p := range paths {
				if rec := serveAs(c, httptest.NewRequest(http.MethodGet, p, nil)); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "alert") {
					t.Errorf("design's own logo: %s = %d", p, rec.Code)
				}
			}
		})
	}
}

// A logo that passes is still served, under the sandboxed image policy.
func TestPlainStoredSVGIsServedSandboxed(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardsAdmin(t)
	svg := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10"/></svg>`
	if rec := serveAs(c, uploadFile(t, "/admin/branding", csrfOf(t, c, "/admin/settings"), "logo", "logo.svg", []byte(svg))); rec.Code != http.StatusFound {
		t.Fatalf("upload = %d", rec.Code)
	}
	for _, rec := range []*httptest.ResponseRecorder{newClient(t, srv.Handler()).get("/logo.img", nil), c.get("/admin/branding/logo/img", nil)} {
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != svgContentType ||
			rec.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox; frame-ancestors 'none'" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("logo = %d, %v", rec.Code, rec.Header())
		}
	}
}
