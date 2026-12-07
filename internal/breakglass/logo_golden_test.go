package breakglass

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"image"
	"image/color"
	"image/png"
	"testing"
)

// goldenVersion is the LogoDrawingVersion the golden hashes below were made
// with.
const goldenVersion = 1

// goldenDrawings are the SHA-256 of the pixels LogoPNG draws for fixed logos
// in each treatment, at goldenVersion.
var goldenDrawings = map[string]string{
	"svg asis":  "273dfdab0ec7ea1fec2eb74ddc3c4b90c900a0c2493ff4c715850fcea19d6fdd",
	"svg white": "450301a17cc16a11a8c6ca9807b8765325425db2f42c6b880aa322109e9bdc3c",
	"svg panel": "273dfdab0ec7ea1fec2eb74ddc3c4b90c900a0c2493ff4c715850fcea19d6fdd",
	"png asis":  "546b58f1a9e991cb02fbce677939984069519db884254f2750b054adc9d61ceb",
	"png white": "4c9c02c332f993a37308784cd97050b61130512a1dcca4236153fbd9d506b76b",
	"png panel": "546b58f1a9e991cb02fbce677939984069519db884254f2750b054adc9d61ceb",
}

const goldenSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 20"><rect width="40" height="20" rx="4" fill="#0b7bbf"/><circle cx="20" cy="10" r="6" fill="#fdb913"/><path d="M4 16 L36 4" stroke="#003a5c" stroke-width="2"/></svg>`

// goldenPNG is a fixed 900 by 400 logo, larger than logoSide, so the drawing
// scales it.
func goldenPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 900, 400))
	for y := range 400 {
		for x := range 900 {
			a := uint8(255)
			if (x/40+y/40)%3 == 0 {
				a = 0
			}
			img.SetNRGBA(x, y, color.NRGBA{uint8(x % 256), uint8(y % 256), uint8((x + y) % 256), a})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestLogoDrawingGolden fails when LogoPNG draws a fixed logo differently.
// The gateway stores the scan page's logos under a key that includes
// LogoDrawingVersion, so a change to the drawing must raise it, or the
// stored drawings would no longer match a fresh one. Raise
// LogoDrawingVersion and goldenVersion together, and replace the hashes
// with the ones this test prints.
func TestLogoDrawingGolden(t *testing.T) {
	if LogoDrawingVersion != goldenVersion {
		t.Fatalf("LogoDrawingVersion is %d and the golden hashes are for %d: replace them with the hashes below and raise goldenVersion", LogoDrawingVersion, goldenVersion)
	}
	logos := map[string][2]string{"svg": {goldenSVG, "image/svg+xml"}, "png": {string(goldenPNG(t)), "image/png"}}
	for _, kind := range []string{"svg", "png"} {
		for _, mode := range []string{LogoAsIs, LogoWhite, LogoPanel} {
			name := kind + " " + mode
			out, ok := LogoPNG([]byte(logos[kind][0]), logos[kind][1], mode)
			if !ok {
				t.Fatalf("%s: the logo did not draw", name)
			}
			img, err := png.Decode(bytes.NewReader(out))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			nrgba := image.NewNRGBA(img.Bounds())
			for y := img.Bounds().Min.Y; y < img.Bounds().Max.Y; y++ {
				for x := img.Bounds().Min.X; x < img.Bounds().Max.X; x++ {
					nrgba.Set(x, y, img.At(x, y))
				}
			}
			sum := sha256.Sum256(append([]byte(img.Bounds().String()), nrgba.Pix...))
			if got := hex.EncodeToString(sum[:]); got != goldenDrawings[name] {
				t.Errorf("%s: the drawing has changed (%s). Raise LogoDrawingVersion and goldenVersion, and set this hash", name, got)
			}
		}
	}
}
