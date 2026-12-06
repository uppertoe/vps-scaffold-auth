package breakglass

import (
	"errors"
	"testing"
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
