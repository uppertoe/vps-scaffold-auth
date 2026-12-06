package server

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
)

// Drawing a card decodes images into memory: a card's PDF takes about 5 MiB
// and its QR code about 2 MiB, and reading an uploaded logo or drawing a
// preview decodes the logo too. Under the container's 128 MiB limit, 32 PDFs
// or 64 QR codes at once were enough to kill the gateway, and sign-in for
// every app with it (docs/benchmarks.md). Every such drawing takes one of
// renderSlotCount slots first, and the rest wait for a slot for up to
// renderWait. Sign-in and /verify draw nothing and never take a slot; the
// logo on a card's scan page takes one only if one is free (cardLogo).

// renderSlotCount is how many drawings run at once in the whole process.
const renderSlotCount = 2

// renderWait is how long a drawing waits for a slot before the request is
// answered 503 (Server.renderWait, which tests shorten).
const renderWait = 20 * time.Second

// readingWait is how long the design editor waits for a slot to read its
// logos' colours. Without one, the editor is shown without that check, so
// only drawings wait.
const readingWait = time.Second

// renderSlots is the process's one limiter; every Server uses it.
var renderSlots = newRenderLimiter(renderSlotCount)

// renderLimiter holds the drawing slots. waits counts the acquisitions
// that found no slot free and had to wait.
type renderLimiter struct {
	slots chan struct{}
	waits atomic.Int64
}

func newRenderLimiter(n int) *renderLimiter {
	return &renderLimiter{slots: make(chan struct{}, n)}
}

// acquire waits for a slot until ctx ends. The release it returns may be
// called more than once.
func (l *renderLimiter) acquire(ctx context.Context) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case l.slots <- struct{}{}:
		return l.releaser(), nil
	default:
	}
	l.waits.Add(1)
	select {
	case l.slots <- struct{}{}:
		return l.releaser(), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// tryAcquire takes a slot only if one is free now.
func (l *renderLimiter) tryAcquire() (release func(), ok bool) {
	select {
	case l.slots <- struct{}{}:
		return l.releaser(), true
	default:
		return nil, false
	}
}

func (l *renderLimiter) releaser() func() {
	var once sync.Once
	return func() { once.Do(func() { <-l.slots }) }
}

// renderDraw waits up to s.renderWait for a drawing slot and runs draw
// holding it. ok is false when no slot came free, or the client went away
// first: draw has not run, the occurrence is logged, and the caller answers
// with renderBusy or renderBusyText.
func (s *Server) renderDraw(ctx context.Context, draw func()) (ok bool) {
	if !s.drawWithin(ctx, s.renderWait, draw) {
		slog.Warn("render: no drawing slot came free in time; answered 503", "wait", s.renderWait.String())
		return false
	}
	return true
}

// drawWithin runs draw holding a slot, waiting up to wait for one. The slot
// is released by a defer, so a draw that panics still gives it back.
func (s *Server) drawWithin(ctx context.Context, wait time.Duration, draw func()) bool {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	release, err := s.renders.acquire(ctx)
	if err != nil {
		return false
	}
	defer release()
	draw()
	return true
}

// tryDraw runs draw holding a slot only if one is free now, releasing it by
// a defer as drawWithin does.
func (s *Server) tryDraw(draw func()) bool {
	release, ok := s.renders.tryAcquire()
	if !ok {
		return false
	}
	defer release()
	draw()
	return true
}

// The wording when no slot came free.
const (
	msgRenderBusyTitle   = "We are preparing other cards"
	msgRenderBusyDrawing = "We have not been able to prepare this card yet. Please try again in a minute."
	msgRenderBusyUpload  = "We have not saved this image yet. Please try again in a minute."
)

// renderBusyText answers a request for a drawing (a PDF, PNG or SVG) when
// no slot came free.
func renderBusyText(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "30")
	http.Error(w, msgRenderBusyDrawing, http.StatusServiceUnavailable)
}

// renderBusy answers an admin page that reads an upload when no slot came
// free.
func (s *Server) renderBusy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "30")
	s.renderAdmin(w, r, http.StatusServiceUnavailable, "admin_message", adminData{
		Title:   msgRenderBusyTitle,
		Message: msgRenderBusyUpload,
	})
}

// The drawings the slots guard, as variables so tests can count how many
// run at once.
var (
	drawCardPDF = func(c breakglass.Card) ([]byte, error) { return c.PDF() }
	drawCardSVG = func(c breakglass.Card) []byte { return c.SVG() }
	drawQRPNG   = breakglass.QRPNG
	drawLogoPNG = breakglass.LogoPNG
	logoSolid   = breakglass.LogoSolid
	logoInk     = breakglass.LogoInk
)

// drawSVG serves a card's SVG drawing, once a slot is free.
func (s *Server) drawSVG(w http.ResponseWriter, r *http.Request, card breakglass.Card) {
	var svg []byte
	if !s.renderDraw(r.Context(), func() { svg = drawCardSVG(card) }) {
		renderBusyText(w)
		return
	}
	writeSVG(w, svg)
}
