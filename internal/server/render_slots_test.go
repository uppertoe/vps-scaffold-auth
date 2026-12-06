package server

import (
	"bytes"
	"context"
	"errors"
	"html"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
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
	return uploadFile(t, path, csrf, field, "logo.png", testPNG(t, 24, 24, false, 3))
}

// uploadFile posts data as field to path, with the page's form token.
func uploadFile(t *testing.T, path, csrf, field, name string, data []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("csrf", csrf)
	mw.WriteField("name", "Busy test")
	fw, _ := mw.CreateFormFile(field, name)
	fw.Write(data)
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
		want := msgRenderBusyDrawing
		if a.page {
			want = html.EscapeString(msgRenderBusyUpload)
		}
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(body, want) {
			t.Errorf("%s with every slot taken = %d: %.200s", a.name, rec.Code, body)
		}
		if a.page != strings.Contains(body, "<html") {
			t.Errorf("%s: page = %v, want %v", a.name, !a.page, a.page)
		}
		if time.Since(start) < 40*time.Millisecond {
			t.Errorf("%s did not wait for a slot", a.name)
		}
	}
	// The design editor does not wait for a drawing: it is shown without
	// the logo colours once readingWait has passed.
	for _, p := range []string{"/admin/break/designs/" + did, "/admin/break/designs/new"} {
		start := time.Now()
		rec := c.get(p, nil)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `data-ink-site="#`) {
			t.Errorf("%s with every slot taken = %d", p, rec.Code)
		}
		if el := time.Since(start); el < readingWait/2 || el > 3*readingWait {
			t.Errorf("%s took %s, want about %s", p, el, readingWait)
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
	srv.renderWait = time.Second // a request that waited would fail fast
	release := holdSlots(t, srv)

	u := newClient(t, srv.Handler())
	if rec := u.get("/login", nil); rec.Code != http.StatusOK {
		t.Errorf("/login = %d", rec.Code)
	}
	loginAs(t, u, sender, "user@example.com", nil)
	if rec := u.get("/verify", guard); rec.Code != http.StatusOK {
		t.Errorf("/verify = %d", rec.Code)
	}
	anon := newClient(t, srv.Handler())
	rec := anon.get("/break/"+token, nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "/card-logo/") {
		t.Errorf("scan page = %d, logo shown = %v", rec.Code, strings.Contains(rec.Body.String(), "/card-logo/"))
	}
	if rec := anon.get("/card-logo/"+did, nil); rec.Code != http.StatusNotFound {
		t.Errorf("card logo with no slot = %d, want 404", rec.Code)
	}
	// Nothing above waited for a slot, or drew without one.
	if n := srv.renders.waits.Load(); n != 0 {
		t.Errorf("sign-in, /verify or a scan waited for a drawing slot %d times", n)
	}
	if _, total := d.counts(); total != 0 {
		t.Errorf("%d drawings ran without a slot", total)
	}
	release()
	if rec := anon.get("/card-logo/"+did, nil); rec.Code != http.StatusOK {
		t.Errorf("card logo once a slot is free = %d", rec.Code)
	}
}

// slotsFree fails unless every drawing slot has been given back.
func slotsFree(t *testing.T, srv *Server) {
	t.Helper()
	if n := len(srv.renders.slots); n != 0 {
		t.Errorf("%d drawing slots are still held", n)
	}
}

// A drawing that cannot get a slot within renderWait is answered 503, even
// when its client waits on.
func TestRenderWaitEndsAWait(t *testing.T) {
	srv, _, c := cardsAdmin(t)
	pdf := renderPaths(t, srv, c)[0]
	d := countDraws(t, srv, 0)
	srv.renderWait = 100 * time.Millisecond
	holdSlots(t, srv)
	start := time.Now()
	got := make(chan int, 1)
	go func() { got <- serveAs(c, httptest.NewRequest(http.MethodGet, pdf, nil)).Code }()
	select {
	case code := <-got:
		if code != http.StatusServiceUnavailable {
			t.Errorf("PDF after renderWait = %d, want 503", code)
		}
		if el := time.Since(start); el < srv.renderWait {
			t.Errorf("answered after %s, before renderWait", el)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request waited past renderWait")
	}
	if _, total := d.counts(); total != 0 {
		t.Errorf("%d drawings ran", total)
	}
}

// Reading an upload gives its slot back, whether the upload is kept or
// refused.
func TestUploadReleasesItsSlot(t *testing.T) {
	srv, _, c := cardsAdmin(t)
	srv.renders = newRenderLimiter(renderSlotCount)
	csrf := csrfOf(t, c, "/admin/settings")
	for name, up := range map[string]struct {
		file string
		data []byte
		code int
	}{
		"a PNG":             {"logo.png", testPNG(t, 24, 24, false, 3), http.StatusFound},
		"an SVG":            {"logo.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"/>`), http.StatusFound},
		"a refused SVG":     {"logo.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><use href="#a"/></svg>`), http.StatusBadRequest},
		"a refused PNG":     {"logo.png", testPNG(t, breakglass.MaxRasterSide+1, 1, false, 9), http.StatusBadRequest},
		"an undrawable SVG": {"logo.svg", []byte(undrawableSVG), http.StatusBadRequest},
	} {
		if rec := serveAs(c, uploadFile(t, "/admin/branding", csrf, "logo", up.file, up.data)); rec.Code != up.code {
			t.Errorf("%s = %d, want %d", name, rec.Code, up.code)
		}
		slotsFree(t, srv)
	}
}

// undrawableSVG passes every other check, but its viewBox made the scale
// infinite and the drawing panic.
const undrawableSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1e-320 1e-320"><rect width="5" height="5"/></svg>`

// serveRecovering serves req and reports whether it panicked.
func serveRecovering(c *client, req *http.Request) (panicked bool) {
	defer func() { panicked = recover() != nil }()
	serveAs(c, req)
	return false
}

// A drawing that panics gives its slot back.
func TestPanickingDrawReturnsItsSlot(t *testing.T) {
	srv, _, c := cardsAdmin(t)
	if rec := serveAs(c, uploadLogo(t, c, "/admin/branding", csrfOf(t, c, "/admin/settings"), "logo")); rec.Code != http.StatusFound {
		t.Fatalf("site logo upload = %d", rec.Code)
	}
	paths := renderPaths(t, srv, c)
	did := strconv.FormatInt(firstDesign(t, srv).ID, 10)
	csrf := csrfOf(t, c, "/admin/settings")
	countDraws(t, srv, 0)
	srv.renderWait = 200 * time.Millisecond // a leaked slot fails fast
	boom := func() { panic("test: the drawing panicked") }
	pdf, svg, qr, logo, solid, ink, vet := drawCardPDF, drawCardSVG, drawQRPNG, drawLogoPNG, logoSolid, logoInk, vetUpload
	t.Cleanup(func() {
		drawCardPDF, drawCardSVG, drawQRPNG, drawLogoPNG, logoSolid, logoInk, vetUpload = pdf, svg, qr, logo, solid, ink, vet
	})
	drawCardPDF = func(breakglass.Card) ([]byte, error) { boom(); return nil, nil }
	drawCardSVG = func(breakglass.Card) []byte { boom(); return nil }
	drawQRPNG = func(string, int) ([]byte, error) { boom(); return nil, nil }
	drawLogoPNG = func([]byte, string, string) ([]byte, bool) { boom(); return nil, false }
	logoSolid = func([]byte, string) (bool, bool) { boom(); return false, false }
	logoInk = func([]byte, string) (string, bool) { boom(); return "", false }
	vetUpload = func(string, []byte) ([]byte, error) { boom(); return nil, nil }

	reqs := map[string]func() *http.Request{}
	for _, p := range paths {
		reqs[p] = func() *http.Request { return httptest.NewRequest(http.MethodGet, p, nil) }
	}
	reqs["design editor"] = func() *http.Request { return httptest.NewRequest(http.MethodGet, "/admin/break/designs/"+did, nil) }
	reqs["new design"] = func() *http.Request { return httptest.NewRequest(http.MethodGet, "/admin/break/designs/new", nil) }
	reqs["card logo"] = func() *http.Request { return httptest.NewRequest(http.MethodGet, "/card-logo/"+did, nil) }
	reqs["upload"] = func() *http.Request { return uploadLogo(t, c, "/admin/branding", csrf, "logo") }
	for name, req := range reqs {
		// More panics than slots: a leaked slot would leave none.
		for range renderSlotCount + 1 {
			if !serveRecovering(c, req()) {
				t.Errorf("%s did not draw", name)
			}
		}
		slotsFree(t, srv)
	}
}

// SVG logos that could not be drawn, or drew without end. Each is refused
// at upload; one already stored makes every card draw without it, at once
// and with no panic.
var badSVGs = map[string]string{
	"an infinite scale": undrawableSVG,
	"a dash":            `<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="1e7" fill="none" stroke="black" stroke-dasharray="0.001"/></svg>`,
	"a dash offset":     `<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="4" fill="none" stroke="black" stroke-dasharray="0.0001" stroke-dashoffset="1e12"/></svg>`,
	"a huge stroke":     `<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="1e7" fill="none" stroke="black" stroke-width="3"/></svg>`,
}

func TestBadStoredSVGs(t *testing.T) {
	for name, svg := range badSVGs {
		t.Run(name, func(t *testing.T) {
			srv, _, c := cardsAdmin(t)
			ctx := context.Background()
			if rec := serveAs(c, uploadFile(t, "/admin/branding", csrfOf(t, c, "/admin/settings"), "logo", "logo.svg", []byte(svg))); rec.Code != http.StatusBadRequest {
				t.Errorf("upload = %d, want 400", rec.Code)
			}
			if b, ok, _ := srv.store.GetBranding(ctx); ok && len(b.Logo) > 0 {
				t.Fatal("the SVG was stored")
			}
			paths := renderPaths(t, srv, c)
			_, token := newCard(t, srv, c, "Assembly Lab 2", "/")
			did := strconv.FormatInt(firstDesign(t, srv).ID, 10)
			if err := srv.store.SetBrandingImage(ctx, store.BrandingLogo, []byte(svg), "image/svg+xml"); err != nil {
				t.Fatal(err)
			}
			srv.forgetBranding()
			srv.renders = newRenderLimiter(renderSlotCount)
			done := make(chan struct{})
			go func() {
				defer close(done)
				for _, p := range paths {
					if serveRecovering(c, httptest.NewRequest(http.MethodGet, p, nil)) {
						t.Errorf("%s panicked", p)
					} else if rec := serveAs(c, httptest.NewRequest(http.MethodGet, p, nil)); rec.Code != http.StatusOK {
						t.Errorf("%s = %d", p, rec.Code)
					}
				}
				anon := newClient(t, srv.Handler())
				if rec := serveAs(anon, httptest.NewRequest(http.MethodGet, "/break/"+token, nil)); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "/card-logo/") {
					t.Errorf("scan page = %d", rec.Code)
				}
				if rec := serveAs(anon, httptest.NewRequest(http.MethodGet, "/card-logo/"+did, nil)); rec.Code != http.StatusNotFound {
					t.Errorf("card logo = %d, want 404", rec.Code)
				}
				if rec := serveAs(c, httptest.NewRequest(http.MethodGet, "/admin/break/designs/"+did, nil)); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `data-ink-site="#`) {
					t.Errorf("design editor = %d", rec.Code)
				}
			}()
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("a card was still drawing the logo after 30 seconds")
			}
			slotsFree(t, srv)
		})
	}
}

// A logo that is slow to draw holds up only its own design: another card's
// scan page, and another scan of the same card, answer while it draws.
func TestSlowLogoHoldsUpNoOtherScan(t *testing.T) {
	srv, _, c := cardsAdmin(t)
	ctx := context.Background()
	if rec := serveAs(c, uploadLogo(t, c, "/admin/branding", csrfOf(t, c, "/admin/settings"), "logo")); rec.Code != http.StatusFound {
		t.Fatalf("site logo upload = %d", rec.Code)
	}
	slowDesign := firstDesign(t, srv)
	slowDesign.LogoMode = store.DesignLogoWhite
	if err := srv.store.SaveCardDesign(ctx, slowDesign, false); err != nil {
		t.Fatal(err)
	}
	quick := slowDesign
	quick.ID, quick.Name, quick.LogoMode = 0, "Quick", store.DesignLogoAsIs
	quickID, err := srv.store.CreateCardDesign(ctx, quick)
	if err != nil {
		t.Fatal(err)
	}
	_, slowToken := newCard(t, srv, c, "Slow bench", "/")
	rec := c.postForm("/admin/break", url.Values{"csrf": {csrfOf(t, c, "/admin/break/new")}, "label": {"Quick bench"}, "app": {"notebook"},
		"page.notebook": {"/"}, "design": {strconv.FormatInt(quickID, 10)}})
	if rec.Code != http.StatusFound {
		t.Fatalf("create = %d", rec.Code)
	}
	qid, _ := strconv.ParseInt(strings.TrimPrefix(rec.Header().Get("Location"), "/admin/break/"), 10, 64)
	qcode, _, _ := srv.store.GetBreakGlassCode(ctx, qid)
	quickToken, _ := srv.secrets.Open(qcode.TokenEnc)

	srv.renders = newRenderLimiter(renderSlotCount)
	started, finish := make(chan struct{}), make(chan struct{})
	logo := drawLogoPNG
	t.Cleanup(func() { drawLogoPNG = logo })
	drawLogoPNG = func(data []byte, mime, mode string) ([]byte, bool) {
		if mode == store.DesignLogoWhite {
			close(started)
			<-finish
		}
		return logo(data, mime, mode)
	}
	anon := newClient(t, srv.Handler())
	slowDone := make(chan int, 1)
	go func() { slowDone <- serveAs(anon, httptest.NewRequest(http.MethodGet, "/break/"+slowToken, nil)).Code }()
	<-started
	others := make(chan []int, 1)
	go func() {
		quick := serveAs(anon, httptest.NewRequest(http.MethodGet, "/break/"+quickToken, nil))
		again := serveAs(anon, httptest.NewRequest(http.MethodGet, "/break/"+slowToken, nil))
		if !strings.Contains(quick.Body.String(), "/card-logo/"+strconv.FormatInt(quickID, 10)) {
			t.Error("the other card's scan page lacks its logo")
		}
		others <- []int{quick.Code, again.Code}
	}()
	select {
	case codes := <-others:
		if codes[0] != http.StatusOK || codes[1] != http.StatusOK {
			t.Errorf("scan pages while a logo draws = %v", codes)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a slow logo held up other scan pages")
	}
	select {
	case <-slowDone:
		t.Fatal("the slow scan finished before its logo")
	default:
	}
	close(finish)
	if code := <-slowDone; code != http.StatusOK {
		t.Errorf("slow scan = %d", code)
	}
	slotsFree(t, srv)
}
