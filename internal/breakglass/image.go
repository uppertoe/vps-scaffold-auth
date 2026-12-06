package breakglass

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg" // registers JPEG for image.DecodeConfig
	"image/png"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/srwiley/oksvg"
	"github.com/srwiley/rasterx"
)

// pdfImage prepares an uploaded image for embedding in a PDF. PNG and JPEG pass
// through unchanged; SVG is rasterized (pure Go, preserving aspect ratio) to a
// transparent PNG whose longest side is `size` pixels. It returns the bytes and
// the fpdf image type ("PNG" or "JPG").
func pdfImage(data []byte, mime string, size int) ([]byte, string, error) {
	switch detectImage(data, mime) {
	case "svg":
		if err := CheckSVG(data); err != nil {
			return nil, "", err
		}
		png, err := rasterizeSVG(data, size)
		return png, "PNG", err
	case "png":
		// Never the stored bytes: see CanonicalPNG. This also covers images
		// stored before uploads were re-encoded.
		canon, err := CanonicalPNG(data)
		if err != nil {
			return nil, "", err
		}
		return canon, "PNG", nil
	case "jpeg":
		if err := CheckRaster(data); err != nil {
			return nil, "", err
		}
		return data, "JPG", nil
	default:
		return nil, "", fmt.Errorf("breakglass: unsupported image type %q", mime)
	}
}

// MaxRasterSide bounds a PNG or JPEG's width and height in pixels. The PDF
// library decodes the whole image to embed it, so a small file declaring large
// dimensions costs memory: about 20 MB at 1000 px a side for 8-bit RGBA, but
// over 128 MB at 3000 px, enough to kill the service and with it forward_auth
// for every gated site. Cards draw images at 256 px, so 1000 px loses nothing.
const MaxRasterSide = 1000

// ErrImageTooLarge reports an image refused by CheckRaster for its dimensions
// or bit depth.
var ErrImageTooLarge = errors.New("breakglass: image too large to embed")

// CheckRaster refuses a PNG or JPEG whose header declares more than
// MaxRasterSide on either side or 16-bit colour (which doubles the decoded
// size), and a PNG whose pixel data Go cannot decode within those bounds. It
// is applied at upload and again before embedding. On its own it does not make
// a PNG safe to hand to the PDF library, which parses PNG chunks differently
// from Go: use CanonicalPNG for that.
func CheckRaster(data []byte) error {
	format, err := checkHeader(data)
	if err != nil || format != "png" {
		return err
	}
	if _, err := png.Decode(bytes.NewReader(data)); err != nil {
		return fmt.Errorf("breakglass: unreadable image: %w", err)
	}
	return nil
}

// CanonicalPNG returns the image re-encoded by Go's own PNG encoder, after the
// header checks. The PDF library reads some chunks by a fixed length rather
// than the declared one, so an uploaded file can look like a small, valid PNG
// to Go while hiding a second pixel stream that the PDF library inflates
// without bound (a 2 MB upload can reach gigabytes and kill the service, and
// forward_auth for every gated site with it). Bytes written by Go's encoder
// hold only what Go decoded: no hidden chunks, no interlacing, which the PDF
// library cannot embed. The decoded image is at most MaxRasterSide square.
func CanonicalPNG(data []byte) ([]byte, error) {
	if _, err := checkHeader(data); err != nil {
		return nil, err
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("breakglass: unreadable image: %w", err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, fmt.Errorf("breakglass: re-encode image: %w", err)
	}
	return buf.Bytes(), nil
}

// SVG limits. The SVG library expands <use> references while parsing and has
// no bound on nesting or element count, so a 1 KB file of nested <use> copies
// reached gigabytes, enough to kill the service and with it forward_auth for
// every gated site. A logo or glyph needs none of these at scale.
const (
	maxSVGDepth    = 32
	maxSVGElements = 4000
	maxSVGStops    = 256
	// A viewBox, width or height outside these sides is refused: the SVG
	// library scales by size divided by the side, so a side of 1e-320 made
	// the scale infinite and the image to draw into impossibly large, which
	// panicked.
	minSVGSide = 1e-6
	maxSVGSide = 1e9
)

// ErrSVGSize reports an SVG refused by CheckSVG or rasterizeSVG for its
// viewBox, width or height.
var ErrSVGSize = errors.New("breakglass: svg size out of range")

// svgSideOK is whether one side of a viewBox, width or height can be drawn.
// Zero and negative sides are allowed: the SVG library then falls back to
// the width and height, and rasterizeSVG to a square.
func svgSideOK(v float64) bool {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return false
	}
	return v <= 0 || (v >= minSVGSide && v <= maxSVGSide)
}

// checkSVGSizes refuses an <svg> element whose viewBox, width or height is
// not finite or outside the sides svgSideOK allows. A value that does not
// parse is left to the SVG library, which refuses it.
func checkSVGSizes(t xml.StartElement) error {
	for _, a := range t.Attr {
		var vals []string
		switch a.Name.Local {
		case "viewBox":
			vals = strings.FieldsFunc(a.Value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' })
			if len(vals) == 4 {
				vals = vals[2:] // the origin may be anywhere; only the sides scale
			}
		case "width", "height":
			vals = []string{strings.TrimRight(strings.TrimSpace(a.Value), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ%")}
		}
		for _, v := range vals {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil && !errors.Is(err, strconv.ErrRange) {
				continue
			}
			if !svgSideOK(f) {
				return ErrSVGSize
			}
		}
	}
	return nil
}

// ErrSVGTooComplex reports an SVG refused by CheckSVG.
var ErrSVGTooComplex = errors.New("breakglass: svg too complex")

// CheckSVG reads an SVG's XML tokens without building anything and refuses
// <use> elements, DOCTYPE declarations (entities), nesting deeper than
// maxSVGDepth, more than maxSVGElements elements or more than maxSVGStops
// gradient stops, and an <svg> element whose viewBox, width or height is
// not finite, or is too small or too large to draw (checkSVGSizes). It is
// applied at upload and again before rasterising, so SVGs stored before the
// limits existed are covered too.
func CheckSVG(data []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(data))
	depth, elements, stops := 0, 0, 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("breakglass: parse svg: %w", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return ErrSVGTooComplex
		case xml.StartElement:
			depth++
			elements++
			switch strings.ToLower(t.Name.Local) {
			case "use":
				return ErrSVGTooComplex
			case "stop":
				stops++
			case "svg":
				if err := checkSVGSizes(t); err != nil {
					return err
				}
			}
			if depth > maxSVGDepth || elements > maxSVGElements || stops > maxSVGStops {
				return ErrSVGTooComplex
			}
		case xml.EndElement:
			depth--
		}
	}
}

// checkHeader reads only the header and refuses oversized or 16-bit images,
// returning the format ("png" or "jpeg").
func checkHeader(data []byte) (string, error) {
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("breakglass: unreadable image: %w", err)
	}
	if cfg.Width > MaxRasterSide || cfg.Height > MaxRasterSide {
		return "", ErrImageTooLarge
	}
	switch cfg.ColorModel {
	case color.RGBA64Model, color.NRGBA64Model, color.Gray16Model:
		return "", ErrImageTooLarge
	}
	return format, nil
}

// ImageKind classifies uploaded image bytes as "png", "jpeg", "svg", or ""
// (unsupported), for upload validation.
func ImageKind(data []byte, mime string) string {
	return detectImage(data, mime)
}

// detectImage classifies an image by MIME hint and content sniffing.
func detectImage(data []byte, mime string) string {
	// The bytes decide before the declared type: a PNG uploaded as image/jpeg
	// must still be treated (and re-encoded) as a PNG.
	switch {
	case bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G'}):
		return "png"
	case len(data) >= 2 && data[0] == 0xFF && data[1] == 0xD8:
		return "jpeg"
	case strings.Contains(strings.ToLower(mime), "svg"),
		bytes.Contains(data[:min(512, len(data))], []byte("<svg")):
		return "svg"
	}
	return ""
}

// rasterizeSVG renders an SVG to a PNG no larger than size on its longest side,
// preserving the source aspect ratio.
func rasterizeSVG(data []byte, size int) ([]byte, error) {
	icon, err := oksvg.ReadIconStream(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("breakglass: parse svg: %w", err)
	}
	w, h := icon.ViewBox.W, icon.ViewBox.H
	if w <= 0 || h <= 0 {
		w, h = float64(size), float64(size)
	}
	// Whatever the SVG says, the image drawn into is at most size a side. A
	// side that is not a number in that range (an infinite or NaN scale
	// gives one) is refused, never handed to image.NewRGBA, which panics on
	// it.
	scale := float64(size) / math.Max(w, h)
	fw, fh := w*scale+0.5, h*scale+0.5
	if !(fw >= 0 && fw <= float64(size)+1) || !(fh >= 0 && fh <= float64(size)+1) {
		return nil, ErrSVGSize
	}
	ow, oh := max(1, int(fw)), max(1, int(fh))
	icon.SetTarget(0, 0, float64(ow), float64(oh))
	rgba := image.NewRGBA(image.Rect(0, 0, ow, oh))
	scanner := rasterx.NewScannerGV(ow, oh, rgba, rgba.Bounds())
	icon.Draw(rasterx.NewDasher(ow, oh, scanner), 1.0)
	var buf bytes.Buffer
	if err := png.Encode(&buf, rgba); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
