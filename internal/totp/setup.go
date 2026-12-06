package totp

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/boombuler/barcode/qr"
)

// setupAlphabet is Crockford's base32: no I, L, O or U, so a code read aloud
// or copied by hand is not mistaken.
const setupAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// SetupCodeLength is the number of characters in a setup code: 26 base32
// characters, 130 bits, at least the 128 bits ASVS V11.5.1 asks of a secret
// that unlocks an authenticator, though the code is checked online only,
// against a per-address and per-network cap, and lasts a day. Grouped in
// fours it is still short enough to read out over the phone.
//
// Codes made before the length rose to 26 were 16 characters. Nothing reads
// the length of a typed code: it is matched by its hash alone, so a 16-
// character code still pending works until it expires (24 hours), and none
// can be pending a day after the release.
const SetupCodeLength = 26

// NewSetupCode returns a new random setup code, without separators.
func NewSetupCode() (string, error) {
	buf := make([]byte, SetupCodeLength)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, SetupCodeLength)
	for i, b := range buf {
		out[i] = setupAlphabet[int(b)&31] // 256 is a multiple of 32: no bias
	}
	return string(out), nil
}

// FormatSetupCode groups a setup code in fours for display: ABCD-EFGH-….
func FormatSetupCode(code string) string {
	var b strings.Builder
	for i, r := range code {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// NormalizeSetupCode reads a setup code as typed: spaces and hyphens are
// dropped, letters are upper-cased, and the letters Crockford's base32 leaves
// out are read as the digits they resemble. Anything that cannot be part of a
// code is kept, so it fails to match.
func NormalizeSetupCode(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch r {
		case ' ', '-', '\t':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// QRSVG draws content as a QR code in an inline SVG, black on white with the
// four-module quiet zone, scaled to its box. It is markup, not an image
// fetched from a URL, so the otpauth URL it carries is in no address, log or
// history.
func QRSVG(content string) (string, error) {
	code, err := qr.Encode(content, qr.M, qr.Auto)
	if err != nil {
		return "", err
	}
	n := code.Bounds().Dx()
	if n == 0 {
		return "", errors.New("totp: empty QR code")
	}
	const quiet = 4
	total := n + 2*quiet
	var path strings.Builder
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if r, _, _, _ := code.At(x, y).RGBA(); r < 0x8000 {
				fmt.Fprintf(&path, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR code for your authenticator app"><rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="%s"/></svg>`,
		total, total, total, total, path.String()), nil
}
