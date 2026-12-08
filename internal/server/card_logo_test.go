package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/ratelimit"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// forgetCardLogos stands in for an administrator's save after a test has
// written a design or the site logo to the store directly: the background
// pass draws the scan page's logos, and the cached copies are dropped.
func forgetCardLogos(srv *Server) {
	srv.scanLogoPass(context.Background())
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
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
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
		// The scan's button and the activation that follows it.
		holder := newClient(t, srv.Handler())
		holder.get("/break/"+token, nil)
		holder.postForm("/break", url.Values{"token": {token}})
		holder.postForm("/break/activate", url.Values{"token": {token}})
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

// legacyDesign stores a design with its own SVG logo directly, as a release
// before the scan page's logos were stored saved it: nothing is drawn.
func legacyDesign(t *testing.T, srv *Server) (store.CardDesign, string) {
	t.Helper()
	d := firstDesign(t, srv)
	d.LogoSource, d.LogoMode, d.Logo, d.LogoType = store.DesignLogoOwn, store.DesignLogoPanel, []byte(drawableSVG), "image/svg+xml"
	if err := srv.store.SaveCardDesign(context.Background(), d, true); err != nil {
		t.Fatal(err)
	}
	return d, strconv.FormatInt(d.ID, 10)
}

// A design saved before the scan page's logo was stored, by an earlier
// release, has no drawing at the start: the start draws nothing and returns
// at once however slow the drawing, and a scan meanwhile draws nothing and
// shows the title. The background pass, once the listener is open, draws it
// in the same bytes the scan page drew before, and removes drawings no
// design uses.
func TestScanLogoDrawnInTheBackground(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := cardsAdmin(t)
	ctx := context.Background()
	newCard(t, srv, c, "Assembly Lab 1", "/")
	d, did := legacyDesign(t, srv)
	if err := srv.store.PutScanLogo(ctx, "unused", []byte("old drawing")); err != nil {
		t.Fatal(err)
	}
	want, ok := breakglass.LogoPNG(d.Logo, d.LogoType, d.LogoMode)
	if !ok {
		t.Fatal("the SVG does not draw")
	}

	// A drawing that takes as long as the test lets it.
	release, calls := make(chan struct{}), make(chan struct{}, 8)
	logo := drawLogoPNG
	t.Cleanup(func() { drawLogoPNG = logo })
	drawLogoPNG = func(data []byte, mime, mode string) ([]byte, bool) {
		calls <- struct{}{}
		<-release
		return logo(data, mime, mode)
	}
	grace := scanLogoPruneGrace
	t.Cleanup(func() { scanLogoPruneGrace = grace })
	scanLogoPruneGrace = -time.Hour

	start := time.Now()
	again, err := New(srv.cfg, srv.store, sender)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("the start took %v", took)
	}
	if len(calls) != 0 {
		t.Error("the start drew")
	}
	anon := newClient(t, again.Handler())
	if rec := anon.get("/card-logo/"+did, nil); rec.Code != http.StatusNotFound {
		t.Errorf("logo not yet drawn = %d, want 404", rec.Code)
	}

	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	again.StartScanLogos(pctx)
	select {
	case <-calls:
	case <-time.After(30 * time.Second):
		t.Fatal("the background pass did not draw")
	}
	// While the drawing runs, /verify and the scan page answer.
	if rec := anon.get("/card-logo/"+did, nil); rec.Code != http.StatusNotFound {
		t.Errorf("logo while drawing = %d, want 404", rec.Code)
	}
	close(release)
	deadline := time.Now().Add(30 * time.Second)
	for {
		if png, found, _ := again.store.GetScanLogo(ctx, scanLogoKey(d.Logo, d.LogoType, d.LogoMode)); found && png != nil {
			if _, found, _ := again.store.GetScanLogo(ctx, "unused"); !found {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the background pass did not store the drawing and prune")
		}
		time.Sleep(20 * time.Millisecond)
	}
	failDrawings(t)
	dropCardLogos(again)
	rec := anon.get("/card-logo/"+did, nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), want) {
		t.Errorf("logo after the pass = %d with %d bytes, want 200 with the %d drawn", rec.Code, rec.Body.Len(), len(want))
	}
}

// brandingUnreadable is a store whose branding cannot be read.
type brandingUnreadable struct{ store.Store }

func (brandingUnreadable) GetBranding(context.Context) (store.Branding, bool, error) {
	return store.Branding{}, false, errors.New("test: the branding cannot be read")
}

// A pass prunes only from a complete list: while a design's logo cannot be
// resolved (here the site logo cannot be read), nothing is deleted.
func TestScanLogoPassPrunesOnlyFromACompleteList(t *testing.T) {
	srv, _, _ := cardsAdmin(t)
	ctx := context.Background()
	grace := scanLogoPruneGrace
	t.Cleanup(func() { scanLogoPruneGrace = grace })
	scanLogoPruneGrace = -time.Hour
	if firstDesign(t, srv).LogoSource != store.DesignLogoSite {
		t.Fatal("the first design does not use the site logo")
	}
	if err := srv.store.PutScanLogo(ctx, "unused", []byte("drawing")); err != nil {
		t.Fatal(err)
	}
	real := srv.store
	srv.store = brandingUnreadable{real}
	srv.forgetBranding()
	srv.scanLogoPass(ctx)
	if _, found, _ := real.GetScanLogo(ctx, "unused"); !found {
		t.Error("a pass that could not read the site logo pruned")
	}
	srv.store = real
	srv.forgetBranding()
	srv.scanLogoPass(ctx)
	if _, found, _ := real.GetScanLogo(ctx, "unused"); found {
		t.Error("a complete pass did not prune")
	}
}

// A logo that cannot be drawn, or whose drawing panics, is recorded as such:
// the background pass goes on, gives its slot back, and no later pass tries
// the logo again.
func TestScanLogoPassRecordsALogoThatCannotBeDrawn(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	for name, draw := range map[string]func() ([]byte, bool){
		"cannot be drawn": func() ([]byte, bool) { return nil, false },
		"panics":          func() ([]byte, bool) { panic("test: the drawing panicked") },
	} {
		t.Run(name, func(t *testing.T) {
			srv, _, c := cardsAdmin(t)
			ctx := context.Background()
			newCard(t, srv, c, "Assembly Lab 1", "/")
			d, did := legacyDesign(t, srv)
			srv.renders = newRenderLimiter(renderSlotCount)
			n := 0
			logo := drawLogoPNG
			t.Cleanup(func() { drawLogoPNG = logo })
			drawLogoPNG = func([]byte, string, string) ([]byte, bool) { n++; return draw() }
			srv.scanLogoPassWithin(ctx)
			srv.scanLogoPassWithin(ctx)
			if n != 1 {
				t.Errorf("the logo was drawn %d times over two passes, want once", n)
			}
			slotsFree(t, srv)
			if png, found, _ := srv.store.GetScanLogo(ctx, scanLogoKey(d.Logo, d.LogoType, d.LogoMode)); !found || png != nil {
				t.Errorf("the logo is not recorded as one that cannot be drawn: %v, %d bytes", found, len(png))
			}
			dropCardLogos(srv)
			if rec := newClient(t, srv.Handler()).get("/card-logo/"+did, nil); rec.Code != http.StatusNotFound {
				t.Errorf("logo that cannot be drawn = %d, want 404", rec.Code)
			}
		})
	}
}

// /card-logo serves only the logo of a design an active card uses, caches
// for a year under its version and revalidates by ETag otherwise, and is
// limited per client address.
func TestCardLogo(t *testing.T) {
	// Standard build only: card logos are closed in the demonstration build.
	standardOnly(t)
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
