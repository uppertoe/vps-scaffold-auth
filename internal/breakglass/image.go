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

// ErrSVGActive reports an SVG refused by CheckSVG because it holds an
// element, attribute, processing instruction or reference outside what a
// logo needs (svgElements, svgAttr, activeAttrs).
var ErrSVGActive = errors.New("breakglass: svg holds content a logo does not need")

// CheckSVG reads an SVG's XML tokens without building anything and refuses
// <use> elements, DOCTYPE declarations (entities), nesting deeper than
// maxSVGDepth, more than maxSVGElements elements or more than maxSVGStops
// gradient stops, any dash (see dashed), and an <svg> element whose
// viewBox, width or height is not finite, or is too small or too large to
// draw (checkSVGSizes). It accepts only what a logo needs, so that nothing
// can run or fetch when the file is opened as a document (ASVS V1.3.4 and
// V5.4.3): the elements in svgElements, in the SVG namespace or in none;
// elements in the namespaces of inertSpaces (an editor's or the
// metadata's), which a browser gives no behaviour; on an SVG element, only the attributes svgAttr
// allows; no processing instruction but the XML declaration; and, in every
// attribute and style sheet, nothing activeAttrs or cssLocal refuses. It is
// applied at upload and again before rasterising (pdfImage) and before the
// site logo is served (servableLogo in the server), so SVGs stored before
// the limits existed are refused rather than drawn. The cost of drawing
// what passes is bounded by budgetScanner.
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
		case xml.ProcInst:
			// <?xml-stylesheet?> would load a style sheet, or an XSLT
			// transform that writes a new document.
			if t.Target != "xml" {
				return ErrSVGActive
			}
		case xml.StartElement:
			depth++
			elements++
			svg := svgSpace(t.Name.Space)
			switch {
			case svg && t.Name.Local == "use":
				return ErrSVGTooComplex
			case svg && !svgElements[t.Name.Local]:
				return ErrSVGActive
			case !svg && !foreignSpace(t.Name.Space):
				return ErrSVGActive
			}
			if svg {
				switch t.Name.Local {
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
			}
			if dashed(t.Attr) {
				return ErrSVGTooComplex
			}
			if activeAttrs(t.Attr) {
				return ErrSVGActive
			}
			if svg {
				for _, a := range t.Attr {
					if !svgAttr(a.Name) {
						return ErrSVGActive
					}
				}
			}
			if depth > maxSVGDepth || elements > maxSVGElements || stops > maxSVGStops {
				return ErrSVGTooComplex
			}
		case xml.EndElement:
			depth--
			if svgSpace(t.Name.Space) && t.Name.Local == "style" {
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

// The namespaces CheckSVG tells apart.
const (
	nsSVG   = "http://www.w3.org/2000/svg"
	nsXLink = "http://www.w3.org/1999/xlink"
	nsXML   = "http://www.w3.org/XML/1998/namespace"
)

// svgSpace reports whether an element's namespace is SVG's, or none: a
// file without xmlns is read by a browser as plain XML, which draws and
// runs nothing, and the same names are allowed in it.
func svgSpace(space string) bool { return space == "" || space == nsSVG }

// inertSpaces are the namespaces, besides SVG's, whose elements and
// attributes an SVG may hold, each exactly as the tool writes it. A browser
// gives none of them any behaviour. Every other namespace is refused,
// XHTML's, MathML's, XSLT's and XInclude's among them, and so is an unbound
// prefix, which the decoder gives as the bare prefix.
var inertSpaces = map[string]bool{
	// Inkscape's editor state (inkscape:label, sodipodi:namedview).
	"http://www.inkscape.org/namespaces/inkscape":        true,
	"http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd": true,
	// The licence metadata Inkscape writes in <metadata>, and the older
	// Creative Commons namespace that Inkscape before 0.47 wrote.
	"http://www.w3.org/1999/02/22-rdf-syntax-ns#": true,
	"http://purl.org/dc/elements/1.1/":            true,
	"http://creativecommons.org/ns#":              true,
	"http://web.resource.org/cc/":                 true,
	// Illustrator's attributes and metadata (i:extraneous, sfw,
	// variableSets, graph data) in an SVG saved with its options.
	"http://ns.adobe.com/AdobeIllustrator/10.0/": true,
	"http://ns.adobe.com/SaveForWeb/1.0/":        true,
	"http://ns.adobe.com/Variables/1.0/":         true,
	"http://ns.adobe.com/Graphs/1.0/":            true,
	// Sketch's layer types (sketch:type).
	"http://www.bohemiancoding.com/sketch/ns": true,
}

// foreignSpace reports whether an element or attribute in namespace space
// is inert (inertSpaces).
func foreignSpace(space string) bool { return inertSpaces[space] }

// svgElements are the SVG elements a logo uses, as Illustrator, Inkscape
// and Figma export a plain SVG of shapes. <use> is refused separately
// (CheckSVG). Text is not among them: the rasteriser draws no fonts, so a
// logo with lettering should be a PNG or have its text outlined. Nothing
// here runs script, loads a resource or holds another document; references
// between them are fragments (activeAttrs).
var svgElements = map[string]bool{
	"svg": true, "g": true, "defs": true, "title": true, "desc": true, "metadata": true,
	"path": true, "rect": true, "circle": true, "ellipse": true, "line": true, "polyline": true, "polygon": true,
	"linearGradient": true, "radialGradient": true, "stop": true,
	"clipPath": true, "mask": true, "symbol": true, "style": true,
}

// svgAttrs are the attributes without a namespace allowed on an SVG
// element: geometry, presentation, gradients and transforms, the root's
// sizing, and a style sheet's type. href is allowed only as a fragment
// (activeAttrs). stroke-leadlinecap and stroke-linegap are the
// rasteriser's own, and inert in a browser.
var svgAttrs = map[string]bool{
	"id": true, "class": true, "style": true, "type": true, "href": true,
	"version": true, "baseProfile": true, "viewBox": true, "preserveAspectRatio": true,
	"width": true, "height": true, "x": true, "y": true, "x1": true, "y1": true, "x2": true, "y2": true,
	"cx": true, "cy": true, "r": true, "rx": true, "ry": true, "fx": true, "fy": true, "fr": true,
	"d": true, "points": true, "pathLength": true, "transform": true, "refX": true, "refY": true,
	"gradientTransform": true, "gradientUnits": true, "spreadMethod": true, "offset": true,
	"stop-color": true, "stop-opacity": true,
	"clipPathUnits": true, "clip-path": true, "clip-rule": true,
	"mask": true, "maskUnits": true, "maskContentUnits": true,
	"fill": true, "fill-opacity": true, "fill-rule": true, "color": true, "opacity": true,
	"stroke": true, "stroke-width": true, "stroke-linecap": true, "stroke-linejoin": true,
	"stroke-miterlimit": true, "stroke-opacity": true, "stroke-leadlinecap": true, "stroke-linegap": true,
	"display": true, "visibility": true, "overflow": true, "enable-background": true,
	"shape-rendering": true, "vector-effect": true, "paint-order": true, "isolation": true, "mix-blend-mode": true,
}

// svgAttr reports whether an SVG element may carry attribute n: one of
// svgAttrs or a data- attribute, without a namespace; a namespace
// declaration; xlink:href (a fragment, activeAttrs); xml:space or
// xml:lang; or one in an inert namespace (foreignSpace), such as an
// editor's. Any other xlink: or xml: attribute (xml:base) is refused.
func svgAttr(n xml.Name) bool {
	switch n.Space {
	case "":
		return svgAttrs[n.Local] || n.Local == "xmlns" || strings.HasPrefix(n.Local, "data-")
	case "xmlns":
		return true
	case nsXLink, "xlink":
		return n.Local == "href"
	case nsXML, "xml":
		return n.Local == "space" || n.Local == "lang"
	}
	return foreignSpace(n.Space)
}

// activeAttrs reports whether attrs hold an event handler (any attribute
// named on…, in any namespace and any case), an href that is not a
// fragment of this document (#id; so no javascript:, data: or other URL,
// however it is spelt), or a CSS reference outside it (cssLocal). The
// decoder has already decoded entities and character references in the
// values. It applies to every element, an inert one's included; svgAttr
// then limits an SVG element's attributes.
func activeAttrs(attrs []xml.Attr) bool {
	for _, a := range attrs {
		name := strings.ToLower(a.Name.Local)
		if strings.HasPrefix(name, "on") {
			return true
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
