package assertion

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// RFC 8037, appendix A.1 and A.3: the example Ed25519 key and its RFC 7638
// thumbprint, published there, so the kid is checked against a value this
// package did not compute.
const (
	rfc8037D          = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"
	rfc8037X          = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	rfc8037Thumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
)

func rfcSeed(t *testing.T) []byte {
	t.Helper()
	seed, err := base64.RawURLEncoding.DecodeString(rfc8037D)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

func TestKidIsTheRFC7638Thumbprint(t *testing.T) {
	s, err := NewSigner(rfcSeed(t), "https://auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.RawURLEncoding.EncodeToString(s.PublicKey()); got != rfc8037X {
		t.Fatalf("public key = %s, want RFC 8037's %s", got, rfc8037X)
	}
	if s.KID() != rfc8037Thumbprint {
		t.Errorf("kid = %s, want RFC 8037's %s", s.KID(), rfc8037Thumbprint)
	}
	// Recomputed here from the JWK as RFC 7638 writes it, by hand.
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + rfc8037X + `"}`))
	if want := base64.RawURLEncoding.EncodeToString(sum[:]); s.KID() != want {
		t.Errorf("kid = %s, want %s", s.KID(), want)
	}
}

// verify is a small verifier written apart from Mint: it splits the token,
// checks the signature with crypto/ed25519 directly, and decodes the header
// and claims into maps, so a field Mint adds or renames shows up.
func verify(t *testing.T, token string, pub ed25519.PublicKey) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatal("the signature does not verify")
	}
	dec := func(s string) map[string]any {
		raw, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]any{}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	return dec(parts[0]), dec(parts[1])
}

func TestMint(t *testing.T) {
	s, err := NewSigner(rfcSeed(t), "https://auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	tok := mustMint(s.Mint("enquiries", "alice@example.com", "user,admin", "person", "", now))
	pub, _ := base64.RawURLEncoding.DecodeString(rfc8037X)
	h, c := verify(t, tok, pub)
	if len(h) != 3 || h["alg"] != "EdDSA" || h["typ"] != "JWT" || h["kid"] != rfc8037Thumbprint {
		t.Errorf("header = %v", h)
	}
	want := map[string]any{"iss": "https://auth.example.com", "aud": "enquiries", "sub": "alice@example.com",
		"roles": "user,admin", "reader": "person", "iat": float64(1_800_000_000), "exp": float64(1_800_000_060)}
	for k, v := range want {
		if c[k] != v {
			t.Errorf("%s = %v, want %v", k, c[k], v)
		}
	}
	jti, _ := c["jti"].(string)
	if raw, err := base64.RawURLEncoding.DecodeString(jti); err != nil || len(raw) != 12 {
		t.Errorf("jti %q is not 96 bits in base64url", jti)
	}
	if len(c) != len(want)+1 {
		t.Errorf("claims = %v, want exactly %d", c, len(want)+1)
	}
	if again := mustMint(s.Mint("enquiries", "alice@example.com", "user,admin", "person", "", now)); again == tok {
		t.Error("two tokens for the same request are identical; jti is not random")
	}
	// A changed byte anywhere breaks the signature.
	parts := strings.Split(tok, ".")
	forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"boss@example.com"}`)) + "." + parts[2]
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if ed25519.Verify(pub, []byte(strings.Join(strings.Split(forged, ".")[:2], ".")), sig) {
		t.Error("a changed payload still verifies")
	}
}

func TestNewSignerRefusesABadSeed(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		if _, err := NewSigner(make([]byte, n), "https://auth.example.com"); err == nil {
			t.Errorf("a %d-byte seed was accepted", n)
		}
	}
	if _, err := NewSigner(rfcSeed(t), ""); err == nil {
		t.Error("an empty issuer was accepted")
	}
}

func TestGenerate(t *testing.T) {
	seedHex, line := Generate()
	seed, err := hex.DecodeString(seedHex)
	if err != nil || len(seed) != 32 {
		t.Fatalf("seed %q is not 32 bytes of hex", seedHex)
	}
	s, err := NewSigner(seed, "https://auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	set, err := ParseKeySet(strings.NewReader(line + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if pub, ok := set[s.KID()]; !ok || !pub.Equal(s.PublicKey()) {
		t.Errorf("the generated line %q does not name the seed's key", line)
	}
	if other, _ := Generate(); other == seedHex {
		t.Error("two generated seeds are the same")
	}
}

func TestParseKeySet(t *testing.T) {
	good := rfc8037Thumbprint + " " + rfc8037X
	set, err := ParseKeySet(strings.NewReader("# the gateway's keys\n\n" + good + "\n"))
	if err != nil || len(set) != 1 || set[rfc8037Thumbprint] == nil {
		t.Fatalf("set = %v, %v", set, err)
	}
	for name, text := range map[string]string{
		"one field":        rfc8037Thumbprint + "\n",
		"three fields":     good + " extra\n",
		"short key":        rfc8037Thumbprint + " " + rfc8037X[:20] + "\n",
		"padded key":       rfc8037Thumbprint + " " + rfc8037X + "=\n",
		"kid of other key": strings.Replace(good, "kPrK", "kPrL", 1) + "\n",
		"listed twice":     good + "\n" + good + "\n",
	} {
		if _, err := ParseKeySet(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A published key of small order, or a non-canonical one, is refused: Go's
// ed25519.Verify accepts a forged signature under such a key. The identity
// point's line is the one the kit's review used.
func TestParseKeySetRefusesWeakKeys(t *testing.T) {
	identity := make([]byte, 32)
	identity[0] = 1
	if got := Thumbprint(ed25519.PublicKey(identity)); got != "eV9frzBXPTP92MWWMpoFOh0WI_kJLvGlhcNs15APU_s" {
		t.Fatalf("the identity point's kid = %s", got)
	}
	for i, b := range smallOrder {
		for _, sign := range []byte{0, 0x80} {
			k := b
			k[31] |= sign
			pub := ed25519.PublicKey(k[:])
			line := Thumbprint(pub) + " " + base64.RawURLEncoding.EncodeToString(pub) + "\n"
			if _, err := ParseKeySet(strings.NewReader(line)); err == nil || !strings.Contains(err.Error(), "small-order or non-canonical") {
				t.Errorf("blocklist %d sign %#x: err = %v, want the weak-key refusal", i, sign, err)
			}
		}
	}
	// A non-canonical encoding that is not of small order: y = p + 2.
	nc := [32]byte{0xef}
	for i := 1; i < 31; i++ {
		nc[i] = 0xff
	}
	nc[31] = 0x7f
	pub := ed25519.PublicKey(nc[:])
	if _, err := ParseKeySet(strings.NewReader(Thumbprint(pub) + " " + base64.RawURLEncoding.EncodeToString(pub) + "\n")); err == nil {
		t.Error("a non-canonical key was accepted")
	}
	// A real key is still accepted.
	real, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if weakKey(real) {
		t.Error("a generated key was taken as weak")
	}
	if _, err := ParseKeySet(strings.NewReader(Thumbprint(real) + " " + base64.RawURLEncoding.EncodeToString(real) + "\n")); err != nil {
		t.Errorf("a real key was refused: %v", err)
	}
}

// The reason for the refusal: under the identity key, Go's ed25519.Verify
// accepts the signature R = identity, s = 0 for any message.
func TestSmallOrderKeyAcceptsAForgery(t *testing.T) {
	identity := make([]byte, 32)
	identity[0] = 1
	sig := make([]byte, 64)
	sig[0] = 1 // R = the identity point; s = 0
	if !ed25519.Verify(ed25519.PublicKey(identity), []byte("any message at all"), sig) {
		t.Skip("this Go's ed25519.Verify refuses small-order keys; the refusal is still kept")
	}
}

// A canonical y that is not on the curve is refused too, as the apps' kit
// refuses it: y = 2, 7, 8, 11, 12, 13 and 17 are such values, under either
// sign. Real keys, and the points the blocklist does not hold, still pass.
func TestParseKeySetRefusesPointsOffTheCurve(t *testing.T) {
	for _, y := range []byte{2, 7, 8, 11, 12, 13, 17} {
		for _, sign := range []byte{0, 0x80} {
			var k [32]byte
			k[0] = y
			k[31] = sign
			if !weakKey(ed25519.PublicKey(k[:])) {
				t.Errorf("y = %d sign %#x is off the curve but was accepted", y, sign)
			}
		}
	}
	for i := 0; i < 200; i++ {
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		if weakKey(pub) {
			t.Fatalf("generated key %x was refused", []byte(pub))
		}
	}
}

// mustMint is a note from a Mint the test expects to succeed.
func mustMint(tok string, err error) string {
	if err != nil {
		panic(err)
	}
	return tok
}
