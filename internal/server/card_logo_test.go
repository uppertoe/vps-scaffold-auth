package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/ratelimit"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// forgetCardLogos stands in for an administrator's save after a test has
// written a design or the site logo to the store directly: the scan page's
// logos are drawn, and the cached copies dropped.
func forgetCardLogos(srv *Server) {
	srv.storeScanLogos(context.Background(), false)
	dropCardLogos(srv)
}

// dropCardLogos drops the cached copies of the scan page's logos, drawing
// nothing.
func dropCardLogos(srv *Server) {
	srv.cardLogos.mu.Lock()
	srv.cardLogos.m = nil
	srv.cardLogos.mu.Unlock()
}

// drawableSVG is an SVG logo that the rasteriser draws.
const drawableSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 10"><rect width="20" height="10" fill="#c00020"/><circle cx="10" cy="5" r="3" fill="#ffffff"/></svg>`

// failDrawings makes every drawing fail the test if it is called, until the
// test ends or restore is called.
func failDrawings(t *testing.T) (restore func()) {
	t.Helper()
	pdf, svg, qr, logo, solid, ink, vet := drawCardPDF, drawCardSVG, drawQRPNG, drawLogoPNG, logoSolid, logoInk, vetUpload
	restore = func() {
		drawCardPDF, drawCardSVG, drawQRPNG, drawLogoPNG, logoSolid, logoInk, vetUpload = pdf, svg, qr, logo, solid, ink, vet
	}
	t.Cleanup(restore)
	drew := func(what string) { t.Errorf("a request drew: %s", what) }
	drawCardPDF = func(breakglass.Card) ([]byte, error) { drew("a card's PDF"); return nil, errors.New("no drawing") }
	drawCardSVG = func(breakglass.Card) []byte { drew("a card's SVG"); return nil }
	drawQRPNG = func(string, int) ([]byte, error) { drew("a QR code"); return nil, errors.New("no drawing") }
	drawLogoPNG = func([]byte, string, string) ([]byte, bool) { drew("a logo (the rasteriser)"); return nil, false }
	logoSolid = func([]byte, string) (bool, bool) { drew("a logo's solid check"); return false, false }
	logoInk = func([]byte, string) (string, bool) { drew("a logo's ink"); return "", false }
	vetUpload = func(string, []byte) ([]byte, error) { drew("an upload's check"); return nil, errors.New("no drawing") }
	return restore
}

// No public request draws. Saving the site logo, and saving a design with a
// logo of its own, draw the scan page's logo; /card-logo then serves the
// stored bytes, the same bytes the rasteriser draws, and no public page
// calls into any drawing.
func TestNoPublicRequestDraws(t *testing.T) {
	srv, _, c := cardsAdmin(t)
	if rec := serveAs(c, uploadFile(t, "/admin/branding", csrfOf(t, c, "/admin/settings"), "logo", "logo.svg", []byte(drawableSVG))); rec.Code != http.StatusFound {
		t.Fatalf("site logo upload = %d", rec.Code)
	}
	_, token := newCard(t, srv, c, "Assembly Lab 1", "/")
	d := firstDesign(t, srv)
	did := strconv.FormatInt(d.ID, 10)
	want, ok := breakglass.LogoPNG([]byte(drawableSVG), "image/svg+xml", d.LogoMode)
	if !ok {
		t.Fatal("the SVG does not draw")
	}

	check := func(want []byte) {
		t.Helper()
		dropCardLogos(srv)
		anon := newClient(t, srv.Handler())
		rec := anon.get("/card-logo/"+did, nil)
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), want) {
			t.Errorf("/card-logo = %d with %d bytes, want 200 with the %d drawn", rec.Code, rec.Body.Len(), len(want))
		}
		version := srv.cardLogo(context.Background(), d.ID).version
		if rec := anon.get("/card-logo/"+did+"?v="+version, nil); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), want) {
			t.Errorf("/card-logo with its version = %d", rec.Code)
		}
		if rec := anon.get("/break/"+token, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/card-logo/"+did) {
			t.Errorf("scan page = %d, or it lacks the logo", rec.Code)
		}
		for _, p := range []string{"/login", "/logo.img", "/favicon.ico", "/card-logo/0", "/card-logo/" + did + "9"} {
			anon.get(p, nil)
		}
	}
	restore := failDrawings(t)
	check(want)
	restore()

	if rec := serveAs(c, designUpload(t, c, d, testPNG(t, 40, 20, false, 7))); rec.Code != http.StatusFound {
		t.Fatalf("design save = %d", rec.Code)
	}
	d = firstDesign(t, srv)
	want, ok = breakglass.LogoPNG(d.Logo, d.LogoType, d.LogoMode)
	if !ok {
		t.Fatal("the PNG does not draw")
	}
	failDrawings(t)
	check(want)
}

// A design saved before the scan page's logo was stored, by an earlier
// release, has no drawing until the gateway starts: a scan meanwhile draws
// nothing and shows the title. The start draws it, in the same bytes the
// scan page drew before, and removes drawings no design uses.
func TestScanLogoDrawnAtStart(t *testing.T) {
	srv, sender, c := cardsAdmin(t)
	ctx := context.Background()
	newCard(t, srv, c, "Assembly Lab 1", "/")
	d := firstDesign(t, srv)
	did := strconv.FormatInt(d.ID, 10)
	d.LogoSource, d.LogoMode, d.Logo, d.LogoType = store.DesignLogoOwn, store.DesignLogoPanel, []byte(drawableSVG), "image/svg+xml"
	if err := srv.store.SaveCardDesign(ctx, d, true); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.PutScanLogo(ctx, "unused", []byte("old drawing")); err != nil {
		t.Fatal(err)
	}
	want, ok := breakglass.LogoPNG(d.Logo, d.LogoType, d.LogoMode)
	if !ok {
		t.Fatal("the SVG does not draw")
	}

	restore := failDrawings(t)
	dropCardLogos(srv)
	if rec := newClient(t, srv.Handler()).get("/card-logo/"+did, nil); rec.Code != http.StatusNotFound {
		t.Errorf("logo not yet drawn = %d, want 404", rec.Code)
	}
	restore()

	again, err := New(srv.cfg, srv.store, sender)
	if err != nil {
		t.Fatal(err)
	}
	failDrawings(t)
	rec := newClient(t, again.Handler()).get("/card-logo/"+did, nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), want) {
		t.Errorf("logo after the start = %d with %d bytes, want 200 with the %d drawn", rec.Code, rec.Body.Len(), len(want))
	}
	if _, found, err := srv.store.GetScanLogo(ctx, "unused"); err != nil || found {
		t.Errorf("a drawing no design uses was kept: %v, %v", found, err)
	}
}

// /card-logo serves only the logo of a design an active card uses, caches
// for a year under its version and revalidates by ETag otherwise, and is
// limited per client address.
func TestCardLogo(t *testing.T) {
	srv, _ := testServer(t)
	ctx := context.Background()
	d := defaultDesign()
	d.Name, d.LogoSource, d.LogoMode = "Lab", store.DesignLogoOwn, store.DesignLogoPanel
	d.Logo, d.LogoType = testPNG(t, 40, 20, false, 7), "image/png"
	id, err := srv.store.CreateCardDesign(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	path := "/card-logo/" + strconv.FormatInt(id, 10)
	c := newClient(t, srv.Handler())
	if rec := c.get(path, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("logo of a design no card uses = %d, want 404", rec.Code)
	}

	mintCode(t, srv, "Lab 1", "bg_lab")
	codes, err := srv.store.ListBreakGlassCodes(ctx)
	if err != nil || len(codes) != 1 {
		t.Fatalf("codes = %v, %v", codes, err)
	}
	if err := srv.store.SetCardDesign(ctx, codes[0].ID, id); err != nil {
		t.Fatal(err)
	}
	forgetCardLogos(srv)

	rec := c.get(path, nil)
	etag := rec.Header().Get("ETag")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" || etag == "" || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("logo without a version = %d, %v", rec.Code, rec.Header())
	}
	version := srv.cardLogo(ctx, id).version
	if etag != `"`+version+`"` {
		t.Errorf("ETag = %s, want the version %q", etag, version)
	}
	if rec := c.get(path+"?v="+version, nil); rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Errorf("logo with its version = %d, Cache-Control %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	if rec := c.get(path, map[string]string{"If-None-Match": etag}); rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
		t.Errorf("revalidation = %d with %d bytes, want 304 and none", rec.Code, rec.Body.Len())
	}

	// Revoked, the card no longer uses the design, and the logo is not served.
	if err := srv.store.RevokeBreakGlassCode(ctx, codes[0].ID); err != nil {
		t.Fatal(err)
	}
	forgetCardLogos(srv)
	if rec := c.get(path, nil); rec.Code != http.StatusNotFound {
		t.Errorf("logo once the card is revoked = %d, want 404", rec.Code)
	}

	srv.logoLimiter = ratelimit.New(2, time.Minute)
	c.get(path, nil)
	c.get(path, nil)
	if rec := c.get(path, nil); rec.Code != http.StatusTooManyRequests {
		t.Errorf("logo past the per-address limit = %d, want 429", rec.Code)
	}
}
