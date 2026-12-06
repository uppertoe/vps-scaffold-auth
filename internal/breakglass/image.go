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
	"golang.org/x/image/math/fixed"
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

// ErrSVGActive reports an SVG refused by CheckSVG because it holds script,
// active content or a reference to anything outside itself.
var ErrSVGActive = errors.New("breakglass: svg holds script or an external reference")

// CheckSVG reads an SVG's XML tokens without building anything and refuses
// <use> elements, DOCTYPE declarations (entities), nesting deeper than
// maxSVGDepth, more than maxSVGElements elements or more than maxSVGStops
// gradient stops, any dash (see dashed), and an <svg> element whose
// viewBox, width or height is not finite, or is too small or too large to
// draw (checkSVGSizes). It also refuses anything that could run or fetch
// when the file is opened as a document (activeSVG, ASVS V1.3.4 and
// V5.4.3). It is applied at upload and again before rasterising
// (pdfImage) and before the site logo is served (servableLogo in the
// server), so SVGs stored before the limits existed are refused rather
// than drawn. The cost of drawing what passes is bounded by budgetScanner.
func CheckSVG(data []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(data))
	depth, elements, stops, inStyle := 0, 0, 0, 0
	// A <style> sheet is read whole: CDATA sections and comments split it
	// into several tokens, which a browser joins.
	var sheet strings.Builder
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
			name := strings.ToLower(t.Name.Local)
			if activeElements[name] {
				return ErrSVGActive
			}
			switch name {
			case "use":
				return ErrSVGTooComplex
			case "stop":
				stops++
			case "svg":
				if err := checkSVGSizes(t); err != nil {
					return err
				}
			case "style":
				if inStyle == 0 {
					sheet.Reset()
				}
				inStyle++
			}
			if dashed(t.Attr) {
				return ErrSVGTooComplex
			}
			if activeAttrs(t.Attr) {
				return ErrSVGActive
			}
			if depth > maxSVGDepth || elements > maxSVGElements || stops > maxSVGStops {
				return ErrSVGTooComplex
			}
		case xml.EndElement:
			depth--
			if strings.EqualFold(t.Name.Local, "style") {
				inStyle--
				if inStyle == 0 {
					// A sheet can set a dash through a class.
					if strings.Contains(strings.ToLower(sheet.String()), "dash") {
						return ErrSVGTooComplex
					}
					if !cssLocal(sheet.String()) {
						return ErrSVGActive
					}
				}
			}
		case xml.CharData:
			if inStyle > 0 {
				sheet.Write(t)
			}
		}
	}
}

// activeElements are the elements that run script or hold another
// document: refused in any case and any namespace, since the decoder gives
// the name without its prefix.
var activeElements = map[string]bool{
	"script":        true,
	"foreignobject": true,
	"iframe":        true,
	"embed":         true,
	"object":        true,
}

// activeSchemes are the URL schemes refused anywhere in an attribute.
var activeSchemes = []string{"javascript:", "data:", "vbscript:"}

// activeAttrs reports whether attrs hold an event handler (any attribute
// named on…), a script or data URL in any attribute (an <animate> or <set>
// can write one into an href), an href that is not a fragment of this
// document (#id), or a CSS reference outside it (cssLocal). The decoder
// has already decoded entities and character references in the values.
func activeAttrs(attrs []xml.Attr) bool {
	for _, a := range attrs {
		name := strings.ToLower(a.Name.Local)
		if strings.HasPrefix(name, "on") {
			return true
		}
		bare := urlBare(a.Value)
		for _, scheme := range activeSchemes {
			if strings.Contains(bare, scheme) {
				return true
			}
		}
		if name == "href" && !strings.HasPrefix(strings.TrimSpace(a.Value), "#") {
			return true
		}
		if !cssLocal(a.Value) {
			return true
		}
	}
	return false
}

// urlBare is v as a browser reads it as a URL, lower-cased: it ignores
// tabs and line breaks anywhere in a URL, and spaces and control
// characters around it, so all of these are removed.
func urlBare(v string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		if r <= ' ' || r == 0x7f {
			return -1
		}
		return r
	}, v))
}

// cssLocal reports whether CSS text css refers to nothing outside its own
// document: no @import, no image-set(), and every url() a fragment
// (url(#id)). A CSS escape could spell either, so a backslash is refused
// too; a logo's sheet needs none.
func cssLocal(css string) bool {
	lower := strings.ToLower(css)
	if strings.ContainsRune(lower, '\\') || strings.Contains(lower, "@import") || strings.Contains(lower, "image-set(") {
		return false
	}
	for rest := lower; ; {
		i := strings.Index(rest, "url(")
		if i < 0 {
			return true
		}
		rest = rest[i+len("url("):]
		arg := strings.TrimLeft(rest, " \t\n\r\f'\"")
		if !strings.HasPrefix(arg, "#") {
			return false
		}
	}
}

// dashed reports whether attrs set stroke-dasharray or stroke-dashoffset,
// as attributes or in a style attribute. The rasteriser walks a dashed
// stroke one dash at a time, and its offset one dash at a time before
// that, so a tiny dash on a long path ran without end. A logo needs no
// dashes, so anything naming one is refused, however it is spelt.
func dashed(attrs []xml.Attr) bool {
	for _, a := range attrs {
		name := strings.ToLower(a.Name.Local)
		if strings.Contains(name, "dash") {
			return true
		}
		if name == "style" && strings.Contains(strings.ToLower(a.Value), "dash") {
			return true
		}
	}
	return false
}

// CheckSVGDraws is CheckSVG, and then a trial drawing at the size a card
// draws a logo, so that an upload too costly to draw is refused rather than
// stored. The drawing is bounded (budgetScanner).
func CheckSVGDraws(data []byte) error {
	if err := CheckSVG(data); err != nil {
		return err
	}
	_, err := rasterizeSVG(data, logoSide)
	return err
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
	scanner := &budgetScanner{Scanner: rasterx.NewScannerGV(ow, oh, rgba, rgba.Bounds()), bounds: rgba.Bounds()}
	if err := drawWithin(icon, rasterx.NewDasher(ow, oh, scanner)); err != nil {
		return nil, err
	}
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

// The rasteriser flattens every curve into line segments, more of them the
// larger the curve is drawn, walks each segment's whole length even off the
// image, and fills each path across its whole extent. A circle of radius
// 1e7 in a 10-unit viewBox, merely stroked, ran for more than 20 seconds,
// and a thousand wide strokes across the image for eight. These bound one
// SVG's drawing: the segments, their length in pixels, and the area of the
// paths' extents, as a multiple of the image's own area. An ordinary logo
// uses a small fraction of each.
const (
	maxSVGLines      = 500_000
	maxSVGPathPixels = 20_000_000
	maxSVGCoverage   = 64 // the image's area, this many times over
	// A gradient is computed for every pixel it covers: a full image of
	// gradient took about 50 ms to fill at logoSide, against about 1.5 ms
	// for one colour. Its coverage counts this many times over, so a
	// drawing of gradients costs no more than the worst plain one.
	gradientWeight = 8
)

// ErrSVGTooCostly reports an SVG whose drawing passed one of the bounds
// above.
var ErrSVGTooCostly = errors.New("breakglass: svg too costly to draw")

// budgetScanner counts the segments the rasteriser draws, their length and
// the area it fills, and stops the drawing once any passes its bound.
type budgetScanner struct {
	rasterx.Scanner
	bounds   image.Rectangle
	last     fixed.Point26_6
	lines    int
	pixels   float64
	coverage int
	gradient bool // the current colour is a gradient (SetColor)
}

// SetColor notes whether the paths that follow are filled with a gradient,
// whose coverage costs more (gradientWeight).
func (b *budgetScanner) SetColor(c interface{}) {
	_, plain := c.(color.Color)
	b.gradient = !plain
	b.Scanner.SetColor(c)
}

// overBudget is the panic that stops a drawing; drawWithin recovers it.
type overBudget struct{}

func (b *budgetScanner) Start(a fixed.Point26_6) {
	b.last = a
	b.Scanner.Start(a)
}

func (b *budgetScanner) Line(p fixed.Point26_6) {
	b.lines++
	b.pixels += math.Hypot(float64(p.X-b.last.X), float64(p.Y-b.last.Y)) / 64
	b.last = p
	if b.lines > maxSVGLines || !(b.pixels <= maxSVGPathPixels) {
		panic(overBudget{})
	}
	b.Scanner.Line(p)
}

// Draw fills the current path, which costs its extent's area within the
// image.
func (b *budgetScanner) Draw() {
	e := b.Scanner.GetPathExtent()
	r := image.Rect(e.Min.X.Floor(), e.Min.Y.Floor(), e.Max.X.Ceil(), e.Max.Y.Ceil()).Intersect(b.bounds)
	area := r.Dx() * r.Dy()
	if b.gradient {
		area *= gradientWeight
	}
	b.coverage += area
	if b.coverage > maxSVGCoverage*b.bounds.Dx()*b.bounds.Dy() {
		panic(overBudget{})
	}
	b.Scanner.Draw()
}

// drawWithin draws icon, returning ErrSVGTooCostly if the drawing passed
// the budget. Any other panic is not this function's to recover.
func drawWithin(icon *oksvg.SvgIcon, d *rasterx.Dasher) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(overBudget); !ok {
				panic(r)
			}
			err = ErrSVGTooCostly
		}
	}()
	icon.Draw(d, 1.0)
	return nil
}
