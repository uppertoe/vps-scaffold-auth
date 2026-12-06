package server

import (
	"bytes"
	"context"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
)

// drawCounter counts the card drawings running at once.
type drawCounter struct {
	mu         sync.Mutex
	now, most  int
	total      int
	hold       time.Duration
	failPDF    int // the next failPDF PDFs fail
	failedPDFs int
}

func (d *drawCounter) enter() {
	d.mu.Lock()
	d.now++
	d.total++
	d.most = max(d.most, d.now)
	d.mu.Unlock()
	time.Sleep(d.hold)
}

func (d *drawCounter) leave() {
	d.mu.Lock()
	d.now--
	d.mu.Unlock()
}

func (d *drawCounter) counts() (most, total int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.most, d.total
}

// countDraws swaps the drawings for counted ones that each take hold, and
// gives the server its own slots, as many as production has.
func countDraws(t *testing.T, srv *Server, hold time.Duration) *drawCounter {
	t.Helper()
	srv.renders = newRenderLimiter(renderSlotCount)
	d := &drawCounter{hold: hold}
	pdf, svg, qr := drawCardPDF, drawCardSVG, drawQRPNG
	drawCardPDF = func(c breakglass.Card) ([]byte, error) {
		d.enter()
		defer d.leave()
		d.mu.Lock()
		fail := d.failedPDFs < d.failPDF
		if fail {
			d.failedPDFs++
		}
		d.mu.Unlock()
		if fail {
			return nil, errors.New("test: the PDF failed")
		}
		return pdf(c)
	}
	drawCardSVG = func(c breakglass.Card) []byte {
		d.enter()
		defer d.leave()
		return svg(c)
	}
	drawQRPNG = func(content string, size int) ([]byte, error) {
		d.enter()
		defer d.leave()
		return qr(content, size)
	}
	logo, solid, ink := drawLogoPNG, logoSolid, logoInk
	drawLogoPNG = func(data []byte, mime, mode string) ([]byte, bool) {
		d.enter()
		defer d.leave()
		return logo(data, mime, mode)
	}
	logoSolid = func(data []byte, mime string) (bool, bool) {
		d.enter()
		defer d.leave()
		return solid(data, mime)
	}
	logoInk = func(data []byte, mime string) (string, bool) {
		d.enter()
		defer d.leave()
		return ink(data, mime)
	}
	t.Cleanup(func() {
		drawCardPDF, drawCardSVG, drawQRPNG = pdf, svg, qr
		drawLogoPNG, logoSolid, logoInk = logo, solid, ink
	})
	return d
}

// holdSlots takes every drawing slot until the test ends or release is called.
func holdSlots(t *testing.T, srv *Server) (release func()) {
	t.Helper()
	var rs []func()
	for range renderSlotCount {
		r, ok := srv.renders.tryAcquire()
		if !ok {
			t.Fatal("a slot was already taken")
		}
		rs = append(rs, r)
	}
	release = func() {
		for _, r := range rs {
			r()
		}
	}
	t.Cleanup(release)
	return release
}

// serveAs sends req with c's cookies, without touching c, so requests can
// run at once.
func serveAs(c *client, req *http.Request) *httptest.ResponseRecorder {
	req.RemoteAddr = "10.0.0.1:1234"
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	return rec
}

// uploadLogo posts a small PNG as field to path, with the page's form token.
func uploadLogo(t *testing.T, c *client, path, csrf, field string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("csrf", csrf)
	mw.WriteField("name", "Busy test")
	fw, _ := mw.CreateFormFile(field, "logo.png")
	fw.Write(testPNG(t, 24, 24, false, 3))
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

// renderPaths are the drawings an administrator can ask for.
func renderPaths(t *testing.T, srv *Server, c *client) []string {
	t.Helper()
	id, _ := newCard(t, srv, c, "Assembly Lab 1", "/")
	sid, did := strconv.FormatInt(id, 10), strconv.FormatInt(firstDesign(t, srv).ID, 10)
	return []string{
		"/admin/break/" + sid + "/pdf",
		"/admin/break/" + sid + "/qr.png",
		"/admin/break/" + sid + "/card.svg",
		"/admin/break/preview.svg?design=" + did + "&label=X&app=Notebook",
		"/admin/break/designs/" + did + "/card.svg",
		"/admin/break/designs/preview.svg?id=" + did + "&draft=1&size=A4&name=x&steps=One",
	}
}

// Twenty drawings asked for at once run two at a time, and all are served.
func TestRenderSlotsBoundConcurrentDrawings(t *testing.T) {
	srv, _, c := cardsAdmin(t)
	paths := renderPaths(t, srv, c)
	d := countDraws(t, srv, 30*time.Millisecond)
	var wg sync.WaitGroup
	codes := make([]int, 20)
	for i := range codes {
		wg.Go(func() {
			codes[i] = serveAs(c, httptest.NewRequest(http.MethodGet, paths[i%len(paths)], nil)).Code
		})
	}
	wg.Wait()
	for i, code := range codes {
		if code != http.StatusOK {
			t.Errorf("%s = %d", paths[i%len(paths)], code)
		}
	}
	if most, total := d.counts(); most != 2 || total != 20 {
		t.Errorf("at most %d drawings ran at once, %d in all; want 2 and 20", most, total)
	}
}

// A request waiting for a slot whose client goes away is answered 503 and
// draws nothing; so is every page that decodes a logo. Once a slot is free,
// drawings are served again.
func TestRenderSlotWaitEndsWith503(t *testing.T) {
	srv, _, c := cardsAdmin(t)
	paths := renderPaths(t, srv, c)
	did := strconv.FormatInt(firstDesign(t, srv).ID, 10)
	// A site logo, so the design pages decode one.
	if rec := serveAs(c, uploadLogo(t, c, "/admin/branding", csrfOf(t, c, "/admin/settings"), "logo")); rec.Code != http.StatusFound {
		t.Fatalf("site logo upload = %d: %s", rec.Code, rec.Body.String())
	}
	designCSRF := csrfOf(t, c, "/admin/break/designs/"+did)
	settingsCSRF := csrfOf(t, c, "/admin/settings")
	d := countDraws(t, srv, 0)
	release := holdSlots(t, srv)

	type ask struct {
		name string
		req  func() *http.Request
		page bool // answered with the admin page rather than plain text
	}
	var asks []ask
	for _, p := range paths {
		asks = append(asks, ask{p, func() *http.Request { return httptest.NewRequest(http.MethodGet, p, nil) }, false})
	}
	asks = append(asks,
		ask{"design editor", func() *http.Request { return httptest.NewRequest(http.MethodGet, "/admin/break/designs/"+did, nil) }, true},
		ask{"new design", func() *http.Request { return httptest.NewRequest(http.MethodGet, "/admin/break/designs/new", nil) }, true},
		ask{"site logo upload", func() *http.Request { return uploadLogo(t, c, "/admin/branding", settingsCSRF, "logo") }, true},
		ask{"design logo upload", func() *http.Request {
			return uploadLogo(t, c, "/admin/break/designs/"+did+"/save", designCSRF, "logo")
		}, true},
	)
	before, _, _ := srv.store.GetBranding(context.Background())
	for _, a := range asks {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		start := time.Now()
		rec := serveAs(c, a.req().WithContext(ctx))
		cancel()
		body := rec.Body.String()
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(body, "The gateway is busy drawing other cards.") {
			t.Errorf("%s with every slot taken = %d: %.200s", a.name, rec.Code, body)
		}
		if a.page != strings.Contains(body, "<html") {
			t.Errorf("%s: page = %v, want %v", a.name, !a.page, a.page)
		}
		if time.Since(start) < 40*time.Millisecond {
			t.Errorf("%s did not wait for a slot", a.name)
		}
	}
	if _, total := d.counts(); total != 0 {
		t.Errorf("%d drawings ran without a slot", total)
	}
	if after, _, _ := srv.store.GetBranding(context.Background()); !bytes.Equal(after.Logo, before.Logo) {
		t.Error("the refused upload changed the site logo")
	}
	release()
	for _, p := range paths {
		if rec := c.get(p, nil); rec.Code != http.StatusOK {
			t.Errorf("%s once slots are free = %d", p, rec.Code)
		}
	}
}

// A drawing that fails gives its slot back.
func TestRenderSlotReleasedOnError(t *testing.T) {
	srv, _, c := cardsAdmin(t)
	pdf := renderPaths(t, srv, c)[0]
	d := countDraws(t, srv, 0)
	d.failPDF = renderSlotCount + 1
	for i := 0; i <= renderSlotCount; i++ {
		if rec := c.get(pdf, nil); rec.Code != http.StatusInternalServerError {
			t.Fatalf("failing PDF #%d = %d, want 500", i, rec.Code)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if rec := serveAs(c, httptest.NewRequest(http.MethodGet, pdf, nil).WithContext(ctx)); rec.Code != http.StatusOK {
		t.Fatalf("PDF after failures = %d: the failures kept their slots", rec.Code)
	}
}

// With every slot taken, sign-in, /verify and a card's scan page answer at
// once: none of them waits for a slot. The scan page's logo is left out
// until a slot is free.
func TestSignInNeverWaitsForARenderSlot(t *testing.T) {
	srv, sender, c := cardsAdmin(t)
	if rec := serveAs(c, uploadLogo(t, c, "/admin/branding", csrfOf(t, c, "/admin/settings"), "logo")); rec.Code != http.StatusFound {
		t.Fatalf("site logo upload = %d", rec.Code)
	}
	_, token := newCard(t, srv, c, "Assembly Lab 1", "/")
	did := strconv.FormatInt(firstDesign(t, srv).ID, 10)
	guard := anyGuard(t, srv)
	d := countDraws(t, srv, 0)
	release := holdSlots(t, srv)

	anon := newClient(t, srv.Handler())
	done := make(chan struct{})
	go func() {
		defer close(done)
		u := newClient(t, srv.Handler())
		if rec := u.get("/login", nil); rec.Code != http.StatusOK {
			t.Errorf("/login = %d", rec.Code)
		}
		loginAs(t, u, sender, "user@example.com", nil)
		if rec := u.get("/verify", guard); rec.Code != http.StatusOK {
			t.Errorf("/verify = %d", rec.Code)
		}
		rec := anon.get("/break/"+token, nil)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "/card-logo/") {
			t.Errorf("scan page = %d, logo shown = %v", rec.Code, strings.Contains(rec.Body.String(), "/card-logo/"))
		}
		if rec := anon.get("/card-logo/"+did, nil); rec.Code != http.StatusNotFound {
			t.Errorf("card logo with no slot = %d, want 404", rec.Code)
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("sign-in, /verify or the scan page waited for a drawing slot")
	}
	if _, total := d.counts(); total != 0 {
		t.Errorf("%d drawings ran without a slot", total)
	}
	release()
	if rec := anon.get("/card-logo/"+did, nil); rec.Code != http.StatusOK {
		t.Errorf("card logo once a slot is free = %d", rec.Code)
	}
}
