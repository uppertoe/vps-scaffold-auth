package totp

import (
	"strings"
	"testing"
)

func TestSetupCodes(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		c, err := NewSetupCode()
		if err != nil {
			t.Fatal(err)
		}
		if len(c) != SetupCodeLength || strings.Trim(c, setupAlphabet) != "" {
			t.Fatalf("code %q is not %d Crockford characters", c, SetupCodeLength)
		}
		if seen[c] {
			t.Fatalf("code %q repeated", c)
		}
		seen[c] = true
		if got := NormalizeSetupCode(strings.ToLower(FormatSetupCode(c))); got != c {
			t.Fatalf("typed back as %q, want %q", got, c)
		}
	}
	if got := NormalizeSetupCode("abcd efgh-oil0"); got != "ABCDEFGH0110" {
		t.Errorf("NormalizeSetupCode = %q", got)
	}
	if got := FormatSetupCode("ABCDEFGHJKMNPQRS"); got != "ABCD-EFGH-JKMN-PQRS" {
		t.Errorf("FormatSetupCode = %q", got)
	}
}

func TestQRSVG(t *testing.T) {
	svg, err := QRSVG("otpauth://totp/example.com:a@example.com?secret=JBSWY3DPEHPK3PXP&issuer=example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(svg, "<svg ") || !strings.Contains(svg, `<path fill="#000" d="M`) || strings.Contains(svg, "otpauth") {
		t.Fatalf("svg = %.200s", svg)
	}
}

func TestKeyURLKeepsTheSecret(t *testing.T) {
	en, err := Enroll("example.com", "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	u, err := KeyURL("example.com", "a@example.com", en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if u != en.URL {
		t.Fatalf("KeyURL = %q, want %q", u, en.URL)
	}
}

// Reading a typed code is idempotent and drops every separator, whatever is
// typed, so a typed code can only match the hash of a well-formed one.
func FuzzNormalizeSetupCode(f *testing.F) {
	f.Add("abcd-efgh-jkmn-pqrs")
	f.Add(" O I L 0 ")
	f.Add("ß-ǅ\t")
	f.Fuzz(func(t *testing.T, typed string) {
		n := NormalizeSetupCode(typed)
		if NormalizeSetupCode(n) != n {
			t.Fatalf("not idempotent: %q -> %q -> %q", typed, n, NormalizeSetupCode(n))
		}
		if strings.ContainsAny(n, " -\t") {
			t.Fatalf("separator kept: %q -> %q", typed, n)
		}
	})
}
