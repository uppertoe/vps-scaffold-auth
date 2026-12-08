package totp

import (
	"encoding/base32"
	"fmt"
	"strings"
	"testing"
	"time"
)

// rfcSecret is RFC 6238 Appendix B's SHA-1 seed, "12345678901234567890".
var rfcSecret = base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))

// The RFC 6238 Appendix B test vectors for SHA-1 (eight digits). A six-digit
// code is the same truncation taken modulo 10^6, so it is the vector's last
// six digits.
func TestRFC6238Vectors(t *testing.T) {
	for _, v := range []struct {
		unix  int64
		eight string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		at := time.Unix(v.unix, 0)
		want := v.eight[2:]
		got, err := GenerateCode(rfcSecret, at)
		if err != nil || got != want {
			t.Errorf("T=%d: code %q, %v; want %q", v.unix, got, err, want)
		}
		if !validateAt(want, rfcSecret, at) {
			t.Errorf("T=%d: %q is not accepted", v.unix, want)
		}
	}
}

// Validate accepts the current step and one either side, and nothing else.
func TestValidateSkew(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	for d, want := range map[int]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		code, _ := GenerateCode(rfcSecret, at.Add(time.Duration(d*period)*time.Second))
		if got := validateAt(code, rfcSecret, at); got != want {
			t.Errorf("step %+d: %v, want %v", d, got, want)
		}
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", " 12345 "} {
		if validateAt(bad, rfcSecret, at) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// ValidateStep reports the step whose code was given, for each step accepted,
// and refuses what Validate refuses.
func TestValidateStep(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	now := stepAt(at)
	for d := -2; d <= 2; d++ {
		code, _ := GenerateCode(rfcSecret, at.Add(time.Duration(d*period)*time.Second))
		step, ok := validateStepAt(code, rfcSecret, at)
		if want := d >= -1 && d <= 1; ok != want || (ok && step != now+int64(d)) {
			t.Errorf("step %+d: %d, %v; want %d, %v", d, step, ok, now+int64(d), want)
		}
	}
	if _, ok := validateStepAt("abcdef", rfcSecret, at); ok {
		t.Error("a code that is not digits was accepted")
	}
}

// An enrolled secret is 20 random bytes in unpadded base32, and its URL
// carries the parameters in key order, escaped as a path is.
func TestEnrollAndURL(t *testing.T) {
	en, err := Enroll("Example Hospital", "a.person@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := b32NoPadding.DecodeString(en.Secret); err != nil || len(raw) != secretSize || strings.Contains(en.Secret, "=") {
		t.Errorf("secret %q: %d bytes, %v", en.Secret, len(raw), err)
	}
	want := "otpauth://totp/Example%20Hospital:a.person@example.com?algorithm=SHA1&digits=6&issuer=Example%20Hospital&period=30&secret=" + en.Secret
	if en.URL != want {
		t.Errorf("URL = %q, want %q", en.URL, want)
	}
	if u, err := KeyURL("Example Hospital", "a.person@example.com", strings.ToLower(en.Secret)); err != nil || u != want {
		t.Errorf("KeyURL = %q, %v", u, err)
	}
	for _, c := range [][3]string{{"", "a@example.com", en.Secret}, {"x", "", en.Secret}, {"x", "a@example.com", ""}, {"x", "a@example.com", "not base32!"}} {
		if u, err := KeyURL(c[0], c[1], c[2]); err == nil {
			t.Errorf("KeyURL(%q, %q, %q) = %q, want an error", c[0], c[1], c[2], u)
		}
	}
}

func ExampleGenerateCode() {
	code, _ := GenerateCode(rfcSecret, time.Unix(59, 0))
	fmt.Println(code)
	// Output: 287082
}

// A secret that decodes to fewer than ten bytes, an empty or blank one
// above all, is refused: its HMAC key would be empty or short, and its codes
// computable by anyone. Ten bytes is accepted.
func TestShortSecretsAreRefused(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	emptyKeyCode := hotp(nil, uint64(stepAt(at)))
	for _, secret := range []string{"", " ", "\t \n", "========", "MFRGG", "MFRGGZDFMZTWQ2I", "Ünïcode"} {
		if validateAt(emptyKeyCode, secret, at) || validateAt("000000", secret, at) {
			t.Errorf("a code was accepted for the secret %q", secret)
		}
		if _, err := GenerateCode(secret, at); err == nil {
			t.Errorf("GenerateCode(%q) made a code", secret)
		}
		if _, err := KeyURL("example.com", "a@example.com", secret); err == nil {
			t.Errorf("KeyURL(%q) wrote a URL", secret)
		}
	}
	ten := "MFRGGZDFMZTWQ2LK" // ten bytes
	code, err := GenerateCode(ten, at)
	if err != nil || !validateAt(code, ten, at) {
		t.Errorf("a ten-byte secret: %q, %v", code, err)
	}
}

// A secret and URL that pquerna/otp v1.5.0 wrote, as stored for an
// authenticator enrolled before the change, are read and written the same.
func TestSecretEnrolledByTheOldLibrary(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	const pquernaURL = "otpauth://totp/Example%20Hospital:admin@example.com?algorithm=SHA1&digits=6&issuer=Example%20Hospital&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	if u, err := KeyURL("Example Hospital", "admin@example.com", secret); err != nil || u != pquernaURL {
		t.Errorf("KeyURL = %q, %v", u, err)
	}
	// pquerna/otp's code for this secret at 1,800,000,000.
	if c, _ := GenerateCode(secret, time.Unix(1_800_000_000, 0)); c != "877905" {
		t.Errorf("code = %q, want 877905", c)
	}
}

// When two of the steps accepted yield the same code, ValidateStep reports
// the latest of them, as its documentation says: the replay guard keeps that
// step, so reporting an earlier one would leave the same code valid for the
// rest of its window. Two accepted steps share a code about once in 300,000
// secrets, so the test searches for such a secret, the same one every run.
func TestValidateStepReportsTheLatestMatchingStep(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	now := stepAt(at)
	for i := uint64(1); i < 5_000_000; i++ {
		raw := []byte(fmt.Sprintf("seed-%012d", i))
		var codes [3]string
		for d := range codes {
			codes[d] = hotp(raw, uint64(now+int64(d)-1))
		}
		latest := -1
		for a := 0; a < 3; a++ {
			for b := a + 1; b < 3; b++ {
				if codes[a] == codes[b] {
					latest = b
				}
			}
		}
		if latest < 0 {
			continue
		}
		// The code at the latest of two equal pairs, or the later of the pair.
		for b := 2; b >= 0; b-- {
			for a := 0; a < b; a++ {
				if codes[a] == codes[b] {
					latest = b
					b, a = -1, 3 // stop both loops
				}
			}
		}
		secret := b32NoPadding.EncodeToString(raw)
		step, ok := validateStepAt(codes[latest], secret, at)
		if !ok || step != now+int64(latest)-1 {
			t.Fatalf("seed %d: code %s (steps %v) reported step %d, ok=%v; want %d", i, codes[latest], codes, step, ok, now+int64(latest)-1)
		}
		return
	}
	t.Fatal("no secret with two equal codes in the window was found")
}
