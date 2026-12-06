package server

import (
	"context"
	"log"
	"net/http"
	"sync"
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
// answered 503.
const renderWait = 20 * time.Second

// renderSlots is the process's one limiter; every Server uses it.
var renderSlots = newRenderLimiter(renderSlotCount)

// renderLimiter holds the drawing slots.
type renderLimiter struct{ slots chan struct{} }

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

// renderSlot waits up to renderWait for a drawing slot. ok is false when no
// slot came free, or the client went away first; the caller then answers
// with renderBusy or renderBusyText and draws nothing.
func (s *Server) renderSlot(ctx context.Context) (release func(), ok bool) {
	ctx, cancel := context.WithTimeout(ctx, renderWait)
	defer cancel()
	release, err := s.renders.acquire(ctx)
	if err != nil {
		log.Printf("render: no drawing slot came free (%v); answered 503", err)
		return nil, false
	}
	return release, true
}

// renderBusyText answers a request for a drawing (a PDF, PNG or SVG) when
// no slot came free.
func renderBusyText(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "30")
	http.Error(w, "The gateway is busy drawing other cards. Please try again in a minute.", http.StatusServiceUnavailable)
}

// renderBusy answers an admin page that draws when no slot came free.
func (s *Server) renderBusy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "30")
	s.renderAdmin(w, r, http.StatusServiceUnavailable, "admin_message", adminData{
		Title:   "The gateway is busy",
		Message: "The gateway is busy drawing other cards. Please try again in a minute.",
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
	release, ok := s.renderSlot(r.Context())
	if !ok {
		renderBusyText(w)
		return
	}
	svg := drawCardSVG(card)
	release()
	writeSVG(w, svg)
}
