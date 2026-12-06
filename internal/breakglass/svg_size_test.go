package breakglass

import (
	"errors"
	"fmt"
	"image"
	"strings"
	"testing"
	"time"

	"golang.org/x/image/math/fixed"
)

// tinySVG passes every other check, but its viewBox makes the scale
// infinite: before the size checks, rasterising it panicked in
// image.NewRGBA.
const tinySVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1e-320 1e-320"><rect width="5" height="5"/></svg>`

// CheckSVG refuses a viewBox, width or height that is not finite or is too
// small or too large to draw, and accepts ordinary ones.
func TestCheckSVGRefusesUndrawableSizes(t *testing.T) {
	for _, svg := range []string{
		tinySVG,
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 1e400"/>`,
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0,0,NaN,10"/>`,
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1e12 10"/>`,
		`<svg xmlns="http://www.w3.org/2000/svg" width="1e-9px" height="10"/>`,
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><svg viewBox="0 0 1e-320 1"/></svg>`,
	} {
		if err := CheckSVG([]byte(svg)); !errors.Is(err, ErrSVGSize) {
			t.Errorf("CheckSVG(%s) = %v, want ErrSVGSize", svg, err)
		}
	}
	for _, svg := range []string{
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="-5 -5 24 24"><rect width="5" height="5"/></svg>`,
		`<svg xmlns="http://www.w3.org/2000/svg" width="120px" height="40px"/>`,
		`<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" viewBox="0 0 0.5 0.25"/>`,
		`<svg xmlns="http://www.w3.org/2000/svg"/>`,
	} {
		if err := CheckSVG([]byte(svg)); err != nil {
			t.Errorf("CheckSVG(%s) = %v, want nil", svg, err)
		}
	}
}

// rasterizeSVG itself refuses a size it cannot draw, with an error rather
// than a panic, whatever CheckSVG let through.
func TestRasterizeSVGRefusesAnInfiniteScale(t *testing.T) {
	if _, err := rasterizeSVG([]byte(tinySVG), logoSide); !errors.Is(err, ErrSVGSize) {
		t.Errorf("rasterizeSVG = %v, want ErrSVGSize", err)
	}
	png, err := rasterizeSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1e-5 2e-5"><rect width="1e-5" height="2e-5"/></svg>`), logoSide)
	if err != nil || len(png) == 0 {
		t.Errorf("a small but drawable viewBox: %v", err)
	}
	// The card draws without the logo rather than failing.
	if _, ok := prepareLogo([]byte(tinySVG), "image/svg+xml", LogoAsIs); ok {
		t.Error("the undrawable logo was prepared")
	}
}

// dashedSVG drew without end: the rasteriser walks a stroke one dash at a
// time, and the circle is ten million units round.
const dashedSVG = `<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="1e7" fill="none" stroke="black" stroke-dasharray="0.001"/></svg>`

// offsetSVG spent its time advancing a dash offset, a dash at a time,
// before drawing anything.
const offsetSVG = `<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="4" fill="none" stroke="black" stroke-dasharray="0.0001" stroke-dashoffset="1e12"/></svg>`

// hugeSVG has no dash, but its stroke is drawn ten million units round:
// it ran for more than 20 seconds.
const hugeSVG = `<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="1e7" fill="none" stroke="black" stroke-width="3"/></svg>`

// CheckSVG refuses a dash however it is set, and accepts strokes without.
func TestCheckSVGRefusesDashes(t *testing.T) {
	for _, svg := range []string{
		dashedSVG,
		offsetSVG,
		`<svg viewBox="0 0 10 10"><path d="M0 0 L10 10" stroke="black" STROKE-DASHARRAY="1"/></svg>`,
		`<svg viewBox="0 0 10 10"><path d="M0 0 L10 10" style="stroke:black; Stroke-Dasharray: 1 2"/></svg>`,
		`<svg viewBox="0 0 10 10"><path d="M0 0 L10 10" stroke="black" stroke-dashoffset="5"/></svg>`,
		`<svg viewBox="0 0 10 10"><defs><style>.a{stroke-dasharray:0.01}</style></defs><path class="a" d="M0 0 L10 10"/></svg>`,
		`<svg viewBox="0 0 10 10"><defs><style><![CDATA[.a{stroke-dashoffset:9}]]></style></defs><path class="a" d="M0 0 L10 10"/></svg>`,
		`<svg viewBox="0 0 10 10"><path d="M0 0 L10 10" style="&#x73;troke-dasharray:1"/></svg>`,
	} {
		if err := CheckSVG([]byte(svg)); !errors.Is(err, ErrSVGTooComplex) {
			t.Errorf("CheckSVG(%s) = %v, want ErrSVGTooComplex", svg, err)
		}
	}
	for _, svg := range []string{
		`<svg viewBox="0 0 10 10"><title>Dashboard</title><defs><style>.a{stroke:black}</style></defs><path class="a" id="dash-free" d="M0 0 L10 10" stroke-width="2"/></svg>`,
	} {
		if err := CheckSVG([]byte(svg)); err != nil {
			t.Errorf("CheckSVG(%s) = %v, want nil", svg, err)
		}
	}
}

// within fails the test if f has not returned after d.
func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s was still drawing after %s", what, d)
	}
}

// Drawing stops, with ErrSVGTooComplex or ErrSVGTooCostly, once an SVG's
// work passes its budget; an ordinary logo draws.
func TestRasterizeSVGIsBounded(t *testing.T) {
	var dense strings.Builder
	dense.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 600">`)
	for i := range 1000 {
		fmt.Fprintf(&dense, `<circle cx="300" cy="300" r="%d" fill="none" stroke="black" stroke-width="40"/>`, 100+i%250)
	}
	dense.WriteString(`</svg>`)
	for name, svg := range map[string]string{
		"a huge stroke":           hugeSVG,
		"a huge arc, arc join":    `<svg viewBox="0 0 10 10"><path d="M0 0 A 1e7 1e7 0 1 1 10 10 A 1e7 1e7 0 1 1 0 0" stroke="black" stroke-linejoin="arc" stroke-miterlimit="1e9"/></svg>`,
		"a huge fill":             `<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="1e8" fill="black"/></svg>`,
		"a thousand wide strokes": dense.String(),
	} {
		within(t, 10*time.Second, name, func() {
			if _, err := rasterizeSVG([]byte(svg), logoSide); !errors.Is(err, ErrSVGTooCostly) {
				t.Errorf("%s: %v, want ErrSVGTooCostly", name, err)
			}
		})
	}
	ordinary := `<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="4" fill="red" stroke="black" stroke-width="0.5" stroke-linejoin="round"/><path d="M1 1 C 3 9 7 1 9 9 Q 5 5 1 9 Z" fill="blue" stroke="black"/></svg>`
	if err := CheckSVGDraws([]byte(ordinary)); err != nil {
		t.Errorf("an ordinary logo: %v", err)
	}
	if err := CheckSVGDraws([]byte(hugeSVG)); !errors.Is(err, ErrSVGTooCostly) {
		t.Errorf("CheckSVGDraws(huge) = %v", err)
	}
}

// A dashed logo already stored is refused before it is drawn, so a card
// draws without it at once.
func TestDashedLogoIsNotDrawn(t *testing.T) {
	for _, svg := range []string{dashedSVG, offsetSVG} {
		within(t, 10*time.Second, "a dashed logo", func() {
			if _, ok := prepareLogo([]byte(svg), "image/svg+xml", LogoWhite); ok {
				t.Errorf("the dashed logo was drawn: %s", svg)
			}
			if _, err := (Card{Design: Design{Logo: []byte(svg), LogoType: "image/svg+xml", LogoMode: LogoAsIs}, Location: "X"}).PDF(); err != nil {
				t.Errorf("the card's PDF failed: %v", err)
			}
		})
	}
}

// stubScanner is a rasterx.Scanner that draws nothing, with a set extent.
type stubScanner struct{ extent fixed.Rectangle26_6 }

func (stubScanner) Start(fixed.Point26_6)                {}
func (stubScanner) Line(fixed.Point26_6)                 {}
func (stubScanner) Draw()                                {}
func (s stubScanner) GetPathExtent() fixed.Rectangle26_6 { return s.extent }
func (stubScanner) SetBounds(int, int)                   {}
func (stubScanner) SetColor(interface{})                 {}
func (stubScanner) SetWinding(bool)                      {}
func (stubScanner) Clear()                               {}
func (stubScanner) SetClip(image.Rectangle)              {}

// stops reports whether f stopped the drawing as over budget.
func stops(f func()) (stopped bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(overBudget); !ok {
				panic(r)
			}
			stopped = true
		}
	}()
	f()
	return false
}

// Each bound stops a drawing on its own, just past its limit.
func TestBudgetScannerBounds(t *testing.T) {
	bounds := image.Rect(0, 0, 100, 100)
	full := fixed.R(0, 0, 100, 100)
	step := func(i int) fixed.Point26_6 { return fixed.Point26_6{X: fixed.Int26_6(i % 2)} } // 1/64 pixel
	lines := func(n int) func() {
		return func() {
			b := &budgetScanner{Scanner: stubScanner{}, bounds: bounds}
			for i := range n {
				b.Line(step(i))
			}
		}
	}
	if stops(lines(maxSVGLines)) || !stops(lines(maxSVGLines+1)) {
		t.Errorf("the segment bound is not at %d", maxSVGLines)
	}
	length := func(px int) func() {
		return func() {
			b := &budgetScanner{Scanner: stubScanner{}, bounds: bounds}
			b.Start(fixed.Point26_6{})
			b.Line(fixed.Point26_6{X: fixed.I(px)})
		}
	}
	if stops(length(maxSVGPathPixels)) || !stops(length(maxSVGPathPixels+1)) {
		t.Errorf("the path length bound is not at %d", maxSVGPathPixels)
	}
	fills := func(n int, extent fixed.Rectangle26_6) func() {
		return func() {
			b := &budgetScanner{Scanner: stubScanner{extent: extent}, bounds: bounds}
			for range n {
				b.Draw()
			}
		}
	}
	if stops(fills(maxSVGCoverage, full)) || !stops(fills(maxSVGCoverage+1, full)) {
		t.Errorf("the coverage bound is not at %d images", maxSVGCoverage)
	}
	// Only the part of an extent within the image counts.
	if stops(fills(maxSVGCoverage, fixed.R(-1e4, -1e4, 1e4, 1e4))) {
		t.Error("an extent beyond the image counted in full")
	}
}
