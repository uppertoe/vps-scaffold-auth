package server

import (
	"context"
	"fmt"
	"html"
	"math"
	"strings"
	"time"
	"unicode"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
)

// emailLook is the part of an email's view model that the shared layout uses
// (templates/email_parts.html): the brand strip, the brand row with its mark,
// the footer and the dark-mode colours. The emails render with text/template,
// which does not escape, so every string here is HTML-escaped by
// emailLookAt; the colours are "#rrggbb" strings computed from a validated
// hex value.
type emailLook struct {
	BrandName string // the brand name, escaped
	Host      string // the gateway's public host, escaped
	Label     string // the small label at the right of the brand row, or ""
	LogoURL   string // the uploaded logo's public URL, escaped, or "" for the initials
	Initials  string // up to two letters, escaped, shown when there is no logo

	// Light colours: the brand accent, the text on it, and the tinted panel
	// with its text.
	Accent, AccentInk, Tint, TintInk string
	// Dark colours, for clients that honour prefers-color-scheme: the accent
	// lightened until it stands out on the dark card, and its text.
	DarkAccent, DarkAccentInk, DarkTint, DarkTintInk string
}

// emailDarkCard is the card colour in dark mode (see email_parts.html).
const emailDarkCard = "#1b1e23"

// emailLookAt builds the shared look from the branding at now. origin is the
// gateway's public origin (publicOrigin), read by the caller on the request
// goroutine. The accent is the first card design's accent colour, the colour
// the old code email used for its strip and code border.
func (s *Server) emailLookAt(ctx context.Context, origin, label string, now time.Time) emailLook {
	accent := breakglass.DefaultPalette.Accent
	logoURL := ""
	if b, err := s.publicBrandingAt(ctx, now); err == nil {
		accent = hexOrDefault(b.accentColor, accent)
		// Gmail and Outlook do not show SVG images, so an SVG logo gives way
		// to the initials, which every client shows.
		if b.logoVersion != "" && (b.logoType == "image/png" || b.logoType == "image/jpeg") {
			logoURL = origin + "/logo.img?v=" + b.logoVersion
		}
	}
	esc := html.EscapeString
	l := emailLook{
		BrandName: esc(s.cfg.BrandName),
		Host:      esc(originHost(origin)),
		Label:     esc(label),
		LogoURL:   esc(logoURL),
		Initials:  esc(brandInitials(s.cfg.BrandName)),
	}
	l.Accent, l.AccentInk, l.Tint, l.TintInk = lightEmailColours(accent)
	l.DarkAccent, l.DarkAccentInk, l.DarkTint, l.DarkTintInk = darkEmailColours(accent)
	return l
}

// originHost is an origin without its scheme: "auth.example.org", with a
// port only when AUTH_PUBLIC_URL names a non-default one.
func originHost(origin string) string {
	if _, rest, ok := strings.Cut(origin, "://"); ok {
		return rest
	}
	return origin
}

// brandInitials is the mark shown when no logo is set: the first letter or
// digit of each of the brand name's first two words that start with one,
// in capitals. "RCH Anaesthesia" gives "RA".
func brandInitials(name string) string {
	var b strings.Builder
	n := 0
	for _, w := range strings.Fields(name) {
		r := []rune(w)[0]
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			continue
		}
		b.WriteRune(unicode.ToUpper(r))
		if n++; n == 2 {
			break
		}
	}
	return b.String()
}

// The colour helpers below work on "#rrggbb" strings that hexOrDefault has
// validated.

type emailRGB struct{ r, g, b float64 }

func parseEmailRGB(hex string) emailRGB {
	r, g, b, ok := breakglass.ParseHex(hex)
	if !ok {
		return emailRGB{}
	}
	return emailRGB{float64(r), float64(g), float64(b)}
}

func (c emailRGB) hex() string {
	v := func(x float64) int { return int(math.Max(0, math.Min(255, math.Round(x)))) }
	return fmt.Sprintf("#%02x%02x%02x", v(c.r), v(c.g), v(c.b))
}

// mixEmail blends a towards b; t is the fraction of b.
func mixEmail(a, b emailRGB, t float64) emailRGB {
	return emailRGB{a.r + (b.r-a.r)*t, a.g + (b.g-a.g)*t, a.b + (b.b-a.b)*t}
}

var (
	emailWhite = emailRGB{255, 255, 255}
	emailBlack = emailRGB{0, 0, 0}
)

// inkOnEmail is white or the email's near-black ink, whichever contrasts more
// with bg.
func inkOnEmail(bg string) string {
	if breakglass.Contrast("#ffffff", bg) >= breakglass.Contrast("#18202a", bg) {
		return "#ffffff"
	}
	return "#18202a"
}

// towards moves c towards target in steps until it contrasts at least min
// with bg, stopping at target.
func towards(c, target emailRGB, bg string, min float64) string {
	for t := 0.0; t < 1; t += 0.05 {
		if h := mixEmail(c, target, t).hex(); breakglass.Contrast(h, bg) >= min {
			return h
		}
	}
	return target.hex()
}

// lightEmailColours are the accent, its ink, the panel tint (the accent at 8%
// on white) and the code's colour on the tint (the accent darkened to 7:1).
func lightEmailColours(accent string) (acc, accInk, tint, tintInk string) {
	a := parseEmailRGB(accent)
	tint = mixEmail(a, emailWhite, 0.92).hex()
	return a.hex(), inkOnEmail(a.hex()), tint, towards(mixEmail(a, emailBlack, 0.3), emailBlack, tint, 7)
}

// darkEmailColours are the light colours for the dark card: the accent
// lightened until it contrasts 3:1 with the card, so that a dark brand colour
// still shows, its ink, a dark tint and the code's colour on it.
func darkEmailColours(accent string) (acc, accInk, tint, tintInk string) {
	a := parseEmailRGB(towards(parseEmailRGB(accent), emailWhite, emailDarkCard, 3))
	tint = mixEmail(a, parseEmailRGB(emailDarkCard), 0.82).hex()
	return a.hex(), inkOnEmail(a.hex()), tint, towards(mixEmail(a, emailWhite, 0.5), emailWhite, tint, 7)
}
