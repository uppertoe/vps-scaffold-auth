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
		"onbegin, namespaced": `<rect width="1" height="1" i:onbegin="alert(1)" xmlns:i="http://www.inkscape.org/namespaces/inkscape"/>`,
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
		// Found in review: each passed the first, denylist version.
		"xml-stylesheet":           `<?xml-stylesheet href="https://example.com/a.css"?><rect width="1" height="1"/>`,
		"xsl stylesheet":           `<?xml-stylesheet type="text/xsl" href="#x"?><rect width="1" height="1"/>`,
		"xhtml img src":            `<h:img xmlns:h="http://www.w3.org/1999/xhtml" src="https://example.com/a.png"/>`,
		"xhtml img srcset":         `<h:img xmlns:h="http://www.w3.org/1999/xhtml" srcset="https://example.com/a.png 1x"/>`,
		"xhtml video poster":       `<h:video xmlns:h="http://www.w3.org/1999/xhtml" poster="https://example.com/a.png"/>`,
		"xhtml input image":        `<h:input xmlns:h="http://www.w3.org/1999/xhtml" type="image" src="https://example.com/a.png"/>`,
		"xhtml frame":              `<h:frame xmlns:h="http://www.w3.org/1999/xhtml" src="https://example.com/"/>`,
		"xhtml portal":             `<h:portal xmlns:h="http://www.w3.org/1999/xhtml" src="https://example.com/"/>`,
		"xhtml form":               `<h:form xmlns:h="http://www.w3.org/1999/xhtml" action="https://example.com/"/>`,
		"xhtml meta refresh":       `<h:meta xmlns:h="http://www.w3.org/1999/xhtml" http-equiv="refresh" content="0;url=https://example.com/"/>`,
		"default namespace swap":   `<g xmlns="http://www.w3.org/1999/xhtml"><img src="https://example.com/a.png"/></g>`,
		"mathml":                   `<m:math xmlns:m="http://www.w3.org/1998/Math/MathML"><m:mi>x</m:mi></m:math>`,
		"set href to":              `<set attributeName="href" to="https://example.com/a.svg#g"/>`,
		"set xlink:href to":        `<set attributeName="xlink:href" to="https://example.com/a.svg#g"/>`,
		"animate href values":      `<animate attributeName="href" values="#a;https://example.com/a.svg#g"/>`,
		"animate href from":        `<animate attributeName="href" from="https://example.com/a.svg#g" to="#a"/>`,
		"animate href by":          `<animate attributeName="href" by="https://example.com/a.svg#g"/>`,
		"set onclick":              `<rect width="1" height="1"><set attributeName="onclick" to="alert(1)"/></rect>`,
		"animateTransform":         `<animateTransform attributeName="transform" type="rotate" from="0" to="360"/>`,
		"a fragment link":          `<a href="#top"><rect id="top" width="1" height="1"/></a>`,
		"image fragment":           `<image href="#top" width="1" height="1"/>`,
		"text":                     `<text x="0" y="5">Logo</text>`,
		"filter":                   `<filter id="f"><feImage href="#x"/></filter>`,
		"unknown attribute":        `<rect width="1" height="1" src="https://example.com/a.png"/>`,
		"xml:base":                 `<g xml:base="https://example.com/"><rect width="1" height="1"/></g>`,
		"xlink:show":               `<g xlink:show="new"><rect width="1" height="1"/></g>`,
		"svg name in other case":   `<RECT width="1" height="1"/>`,
		"svg-namespace prefix":     `<s:script xmlns:s="http://www.w3.org/2000/svg">alert(1)</s:script>`,
		"unbound prefix element":   `<x:rect width="1" height="1"/>`,
		"svg-namespaced attribute": `<rect xmlns:s="http://www.w3.org/2000/svg" width="1" height="1" s:fill="red"/>`,
		"urn namespace element":    `<x:thing xmlns:x="urn:x"/>`,
		"urn namespace attribute":  `<rect width="1" height="1" x:a="1" xmlns:x="urn:x"/>`,
		"xhtml near-miss https":    `<h:img xmlns:h="https://www.w3.org/1999/xhtml" src="https://example.com/a.png"/>`,
		"xhtml near-miss slash":    `<h:img xmlns:h="http://www.w3.org/1999/xhtml/" src="https://example.com/a.png"/>`,
		"xhtml near-miss case":     `<h:img xmlns:h="http://www.w3.org/1999/XHTML" src="https://example.com/a.png"/>`,
		"xslt":                     `<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0"/>`,
		"xinclude":                 `<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="#x"/>`,
		"inkscape near-miss":       `<i:grid xmlns:i="http://www.inkscape.org/namespaces/inkscape/"/>`,
		"ONBEGIN, namespaced":      `<rect width="1" height="1" i:ONBEGIN="alert(1)" xmlns:i="http://www.inkscape.org/namespaces/inkscape"/>`,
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
		"clip and mask":      `<defs><clipPath id="c"><rect width="5" height="5"/></clipPath><mask id="m"><rect width="10" height="10" fill="white"/></mask></defs><g clip-path="url(#c)" mask="url(#m)"><rect width="10" height="10"/></g>`,
		"symbol":             `<defs><symbol id="s" viewBox="0 0 1 1"><circle cx="0.5" cy="0.5" r="0.5"/></symbol></defs><rect width="10" height="10"/>`,
		"Inkscape export": `<sodipodi:namedview xmlns:sodipodi="http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd" xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" pagecolor="#ffffff" inkscape:zoom="1"><inkscape:grid type="xygrid"/></sodipodi:namedview>` +
			`<metadata><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:cc="http://creativecommons.org/ns#" xmlns:dc="http://purl.org/dc/elements/1.1/"><cc:Work rdf:about=""><dc:format>image/svg+xml</dc:format><dc:type rdf:resource="http://purl.org/dc/dcmitype/StillImage"/></cc:Work></rdf:RDF></metadata>` +
			`<g xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" inkscape:groupmode="layer" inkscape:label="Layer 1"><path d="M0 0h10v10z" xml:space="preserve"/></g>`,
		"Illustrator metadata":   `<metadata><sfw xmlns="http://ns.adobe.com/SaveForWeb/1.0/"><slices/></sfw><v:variableSets xmlns:v="http://ns.adobe.com/Variables/1.0/"/><x:graph xmlns:x="http://ns.adobe.com/Graphs/1.0/"/></metadata><g xmlns:i="http://ns.adobe.com/AdobeIllustrator/10.0/" i:extraneous="self"><rect width="10" height="10"/></g>`,
		"Sketch export":          `<g xmlns:sketch="http://www.bohemiancoding.com/sketch/ns" sketch:type="MSArtboardGroup"><rect width="10" height="10"/></g>`,
		"older Creative Commons": `<metadata><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:cc="http://web.resource.org/cc/"><cc:Work rdf:about=""/></rdf:RDF></metadata>`,
		"Illustrator export":     `<style type="text/css">.st0{fill:#1D1D1B;}</style><g id="Layer_1" data-name="Layer 1"><polygon class="st0" points="0,0 10,0 5,10"/></g>`,
		"Figma export":           `<g clip-path="url(#clip0)"><path fill-rule="evenodd" clip-rule="evenodd" d="M0 0h10v10H0z" fill="#000"/></g><defs><clipPath id="clip0"><rect width="10" height="10" fill="white"/></clipPath></defs>`,
	} {
		data := []byte(`<?xml version="1.0" encoding="UTF-8" standalone="no"?>` + "\n" + svgOpen + body + `</svg>`)
		if err := CheckSVGDraws(data); err != nil {
			t.Errorf("%s: CheckSVGDraws = %v, want nil", name, err)
		}
	}
}
