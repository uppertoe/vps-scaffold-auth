package breakglass

import (
	"errors"
	"testing"
)

// svgOpen starts every case: a logo's root element with the SVG and xlink
// namespaces.
const svgOpen = `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10">`

// CheckSVG refuses an SVG that could run script, hold another document or
// fetch anything outside itself when opened as a document (ASVS V1.3.4 and
// V5.4.3), however it is spelt, and pdfImage, which every drawing of a
// stored logo passes through, refuses it too.
func TestCheckSVGRefusesActiveContent(t *testing.T) {
	for name, body := range map[string]string{
		// Elements, in any case and any namespace.
		"script":                   `<script>alert(1)</script>`,
		"script upper case":        `<SCRIPT>alert(1)</SCRIPT>`,
		"script in a namespace":    `<h:script xmlns:h="http://www.w3.org/1999/xhtml">alert(1)</h:script>`,
		"script, unbound prefix":   `<x:script>alert(1)</x:script>`,
		"foreignObject":            `<foreignObject width="10" height="10"><p xmlns="http://www.w3.org/1999/xhtml">hi</p></foreignObject>`,
		"foreignobject lower case": `<foreignobject width="10" height="10"/>`,
		"iframe":                   `<iframe src="https://example.com/"/>`,
		"embed":                    `<embed src="https://example.com/"/>`,
		"object":                   `<Object data="https://example.com/"/>`,
		// Event attributes.
		"onload":              `<rect width="1" height="1" onload="alert(1)"/>`,
		"onclick upper case":  `<rect width="1" height="1" ONCLICK="alert(1)"/>`,
		"onbegin, namespaced": `<rect width="1" height="1" x:onbegin="alert(1)" xmlns:x="urn:x"/>`,
		// Script and data URLs, however they are spelt.
		"javascript href":           `<a href="javascript:alert(1)"><rect width="1" height="1"/></a>`,
		"javascript xlink:href":     `<a xlink:href="javascript:alert(1)"><rect width="1" height="1"/></a>`,
		"javascript, entities":      `<a href="&#106;&#x61;vascript:alert(1)"><rect width="1" height="1"/></a>`,
		"javascript, whitespace":    `<a href="  java&#x09;script&#10;:alert(1)"><rect width="1" height="1"/></a>`,
		"javascript, case":          `<a href="JaVaScRiPt:alert(1)"><rect width="1" height="1"/></a>`,
		"vbscript href":             `<a href="vbscript:msgbox(1)"><rect width="1" height="1"/></a>`,
		"data href":                 `<image width="1" height="1" href="data:image/svg+xml;base64,PHN2Zy8+"/>`,
		"data xlink:href, spaced":   `<image width="1" height="1" xlink:href=" DATA:text/html,x"/>`,
		"javascript set by animate": `<a><set attributeName="href" to="javascript:alert(1)"/><rect width="1" height="1"/></a>`,
		"data set by animate":       `<a><animate attributeName="href" values="#a;data:text/html,x"/><rect width="1" height="1"/></a>`,
		"vbscript set by animate":   `<a><set attributeName="href" to="vbscript:msgbox(1)"/><rect width="1" height="1"/></a>`,
		"spaced set by animate":     `<a><set attributeName="href" to=" java&#x09;script&#10;:alert(1)"/><rect width="1" height="1"/></a>`,
		"cased set by animate":      `<a><set attributeName="href" to="JaVaScRiPt:alert(1)"/><rect width="1" height="1"/></a>`,
		// External references.
		"external href":           `<image width="1" height="1" href="https://example.com/a.png"/>`,
		"external xlink:href":     `<image width="1" height="1" xlink:href="//example.com/a.png"/>`,
		"relative href":           `<image width="1" height="1" href="a.png"/>`,
		"external gradient href":  `<linearGradient id="g" xlink:href="https://example.com/g.svg#g"/>`,
		"style @import":           `<style>@import "https://example.com/a.css";</style>`,
		"style @IMPORT":           `<style>@IMPORT url(#a);</style>`,
		"style url":               `<style>.a{fill:url(https://example.com/a.svg#g)}</style>`,
		"style url, quoted":       `<style>.a{fill:URL( "https://example.com/a.svg#g")}</style>`,
		"style url, CDATA":        `<style><![CDATA[.a{fill:url(https://example.com/a.svg#g)}]]></style>`,
		"style @import split":     `<style><![CDATA[@imp]]><!-- -->ort "https://example.com/a.css";</style>`,
		"style escape":            `<style>@\69mport "https://example.com/a.css";</style>`,
		"style image-set":         `<style>.a{fill:image-set("https://example.com/a.png" 1x)}</style>`,
		"style attribute url":     `<rect width="1" height="1" style="fill:url(https://example.com/a.svg#g)"/>`,
		"presentation attr url":   `<rect width="1" height="1" fill="url(https://example.com/a.svg#g)"/>`,
		"style attribute escape":  `<rect width="1" height="1" style="fill:u\72l(https://example.com/a.svg#g)"/>`,
		"style attribute @import": `<rect width="1" height="1" style="@import 'https://example.com/a.css'"/>`,
	} {
		data := []byte(svgOpen + body + `</svg>`)
		if err := CheckSVG(data); !errors.Is(err, ErrSVGActive) {
			t.Errorf("%s: CheckSVG = %v, want ErrSVGActive", name, err)
		}
		if err := CheckSVGDraws(data); err == nil {
			t.Errorf("%s: CheckSVGDraws passed it", name)
		}
		if _, _, err := pdfImage(data, "image/svg+xml", logoSide); err == nil {
			t.Errorf("%s: drawn for a card", name)
		}
	}
}

// What a logo legitimately holds passes: references to its own fragments,
// in an href, a presentation attribute, a style attribute or a sheet, and
// an editor's namespaced attributes.
func TestCheckSVGKeepsLocalReferences(t *testing.T) {
	for name, body := range map[string]string{
		"gradient fill":      `<defs><linearGradient id="g"><stop offset="0"/><stop offset="1"/></linearGradient></defs><rect width="10" height="10" fill="url(#g)"/>`,
		"gradient href":      `<defs><linearGradient id="g"><stop offset="0"/></linearGradient><linearGradient id="h" xlink:href="#g"/></defs><rect width="10" height="10" fill="url(#h)"/>`,
		"spaced fragment":    `<defs><linearGradient id="g"><stop offset="0"/></linearGradient><linearGradient id="h" href=" #g"/></defs>`,
		"style attribute":    `<defs><linearGradient id="g"><stop offset="0"/></linearGradient></defs><rect width="10" height="10" style="fill: url( '#g' )"/>`,
		"sheet":              `<defs><linearGradient id="g"><stop offset="0"/></linearGradient><style>.a{fill:url("#g")}</style></defs><rect class="a" width="10" height="10"/>`,
		"editor's namespace": `<g xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" inkscape:label="Layer 1" opacity="0.5" offset="0"><rect width="10" height="10"/></g>`,
		"a fragment link":    `<a href="#top"><rect id="top" width="10" height="10"/></a>`,
	} {
		data := []byte(svgOpen + body + `</svg>`)
		if err := CheckSVGDraws(data); err != nil {
			t.Errorf("%s: CheckSVGDraws = %v, want nil", name, err)
		}
	}
}
