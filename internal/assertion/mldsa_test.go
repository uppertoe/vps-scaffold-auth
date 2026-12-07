package assertion

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// rfc9964 is RFC 9964's appendix A.1 ML-DSA-87 example (Figure 5): the
// all-zero seed, its JWK and a JWS over a fixed payload, so the public key,
// the kid and the signature format are checked against values this package
// did not compute.
type rfc9964Vector struct {
	Priv string
	JWK  struct{ Kid, Kty, Alg, Pub string }
	JWS  string
}

func loadRFC9964(t *testing.T) rfc9964Vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/rfc9964-ml-dsa-87.json")
	if err != nil {
		t.Fatal(err)
	}
	var v rfc9964Vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func rfc9964Seed(t *testing.T, v rfc9964Vector) []byte {
	t.Helper()
	seed, err := hex.DecodeString(v.Priv)
	if err != nil || len(seed) != 32 {
		t.Fatalf("the RFC seed: %v", err)
	}
	return seed
}

// The RFC's seed gives the RFC's public key and kid, its key line parses,
// and the RFC's JWS verifies under that key with an empty context (and not
// with any other), which is how Mint signs.
func TestRFC9964Vector(t *testing.T) {
	v := loadRFC9964(t)
	if v.JWK.Alg != AlgMLDSA87 || v.JWK.Kty != "AKP" {
		t.Fatalf("the vector is %s %s", v.JWK.Kty, v.JWK.Alg)
	}
	s, err := NewMLDSASigner(rfc9964Seed(t, v), "https://auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got := b64.EncodeToString(s.PublicKey()); got != v.JWK.Pub {
		t.Fatal("the public key from the RFC's seed is not the RFC's")
	}
	if s.KID() != v.JWK.Kid {
		t.Fatalf("kid %s, want the RFC's %s", s.KID(), v.JWK.Kid)
	}
	set, err := ParseKeySetMLDSA87(strings.NewReader(v.JWK.Kid + " " + v.JWK.Pub + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	pub := set[v.JWK.Kid]
	p := strings.Split(v.JWS, ".")
	if len(p) != 3 {
		t.Fatalf("the RFC's JWS has %d parts", len(p))
	}
	h, _ := b64.DecodeString(p[0])
	if string(h) != `{"alg":"ML-DSA-87","kid":"`+v.JWK.Kid+`"}` {
		t.Errorf("the RFC's header is %s", h)
	}
	sig, _ := b64.DecodeString(p[2])
	if len(sig) != mldsa.MLDSA87SignatureSize {
		t.Errorf("the RFC's signature is %d bytes", len(sig))
	}
	if err := mldsa.Verify(pub, []byte(p[0]+"."+p[1]), sig, nil); err != nil {
		t.Fatalf("the RFC's JWS does not verify with an empty context: %v", err)
	}
	if err := mldsa.Verify(pub, []byte(p[0]+"."+p[1]), sig, &mldsa.Options{Context: "x"}); err == nil {
		t.Fatal("the RFC's JWS verifies with a context, so the context is not being checked")
	}
}

// A note is a compact JWS with the fixed header, the claims of Signer.Mint
// and a 4,627-byte ML-DSA-87 signature over the signing input with an empty
// context, which the published key line verifies.
func TestMLDSAMint(t *testing.T) {
	v := loadRFC9964(t)
	s, err := NewMLDSASigner(rfc9964Seed(t, v), "https://auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	tok := mustMint(s.Mint("caffeine", "amy@example.com", "user,admin", "person", "", now))
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		t.Fatalf("%d parts", len(p))
	}
	h, _ := b64.DecodeString(p[0])
	if string(h) != `{"alg":"ML-DSA-87","typ":"JWT","kid":"`+v.JWK.Kid+`"}` {
		t.Errorf("header %s", h)
	}
	var c Claims
	raw, _ := b64.DecodeString(p[1])
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	want := Claims{Iss: "https://auth.example.com", Aud: "caffeine", Sub: "amy@example.com", Roles: "user,admin", Reader: "person",
		Iat: now.Unix(), Exp: now.Unix() + 60, Jti: c.Jti}
	if c != want || len(c.Jti) != 16 {
		t.Errorf("claims %+v, want %+v with a 96-bit jti", c, want)
	}
	set, err := ParseKeySetMLDSA87(strings.NewReader(KeyLineMLDSA87(s.PublicKey())))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := b64Strict.DecodeString(p[2])
	if err != nil || len(sig) != mldsa.MLDSA87SignatureSize {
		t.Fatalf("signature: %d bytes, %v", len(sig), err)
	}
	if err := mldsa.Verify(set[s.KID()], []byte(p[0]+"."+p[1]), sig, nil); err != nil {
		t.Errorf("the note does not verify with its published key: %v", err)
	}
	if err := mldsa.Verify(set[s.KID()], []byte(p[0]+"."+p[1]), sig, &mldsa.Options{Context: "Remote-Assertion"}); err == nil {
		t.Error("the note verifies with a context")
	}
}

// Signing is hedged: the same input signed twice gives two signatures, both
// valid. Deterministic signing would give the same one twice.
func TestMLDSASigningIsHedged(t *testing.T) {
	s, err := NewMLDSASigner(make([]byte, 32), "https://auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	in := []byte("the same signing input")
	a, b := s.sign(in), s.sign(in)
	if bytes.Equal(a, b) {
		t.Fatal("two signatures of one input are the same, so signing is not hedged")
	}
	for _, sig := range [][]byte{a, b} {
		if err := mldsa.Verify(s.key.PublicKey(), in, sig, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNewMLDSASignerRefusesABadKey(t *testing.T) {
	for _, n := range []int{0, 31, 33, 64} {
		if _, err := NewMLDSASigner(make([]byte, n), "https://auth.example.com"); err == nil {
			t.Errorf("a %d-byte seed was accepted", n)
		}
	}
	if _, err := NewMLDSASigner(make([]byte, 32), ""); err == nil {
		t.Error("a signer without an issuer was accepted")
	}
}

func TestGenerateMLDSA87(t *testing.T) {
	seedHex, line, err := GenerateMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(seedHex)
	if err != nil || len(seed) != 32 {
		t.Fatalf("seed %q: %v", seedHex, err)
	}
	s, err := NewMLDSASigner(seed, "https://auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if line != KeyLineMLDSA87(s.PublicKey()) {
		t.Error("the printed line is not the seed's key")
	}
	if strings.Contains(line, seedHex) {
		t.Error("the line holds the seed")
	}
	if _, err := ParseKeySetMLDSA87(strings.NewReader(line)); err != nil {
		t.Errorf("the printed line does not parse: %v", err)
	}
}

// The key file holds ML-DSA-87 keys alone, each named by its thumbprint, and
// any other line is refused with its line number.
func TestParseKeySetMLDSA87(t *testing.T) {
	_, a, _ := GenerateMLDSA87()
	_, b, _ := GenerateMLDSA87()
	kidA, pubA, _ := strings.Cut(a, " ")
	set, err := ParseKeySetMLDSA87(strings.NewReader("# rotation\n\n" + a + "\n  " + b + "  \n"))
	if err != nil || len(set) != 2 {
		t.Fatalf("two keys: %d, %v", len(set), err)
	}
	if set[kidA] == nil {
		t.Fatal("the first key is missing")
	}
	raw, _ := b64.DecodeString(pubA)
	ed := KeyLine(make([]byte, 32))
	cut := func(n int) string { return b64.EncodeToString(raw[:n]) }
	cases := map[string]struct{ text, want string }{
		"one field":            {kidA, "want a kid and a public key"},
		"three fields":         {a + " ML-DSA-87", "want a kid and a public key"},
		"a short key":          {kidA + " " + cut(len(raw)-1), "is not 2592 bytes"},
		"a long key":           {kidA + " " + b64.EncodeToString(append(append([]byte(nil), raw...), 0)), "is not 2592 bytes"},
		"an ML-DSA-65 key":     {kidA + " " + cut(1952), "is not 2592 bytes"},
		"an Ed25519 line":      {ed, "is not 2592 bytes"},
		"padded base64url":     {a + "==", "is not 2592 bytes"},
		"standard base64":      {kidA + " " + strings.NewReplacer("-", "+", "_", "/").Replace(pubA) + "+/", "is not 2592 bytes"},
		"not base64":           {kidA + " " + strings.Repeat("*", len(pubA)), "is not 2592 bytes"},
		"another key's kid":    {strings.Fields(b)[0] + " " + pubA, "not the thumbprint"},
		"a kid listed twice":   {a + "\n" + a, "listed twice"},
		"a bad line after one": {a + "\nnonsense", "line 2"},
	}
	for name, tc := range cases {
		_, err := ParseKeySetMLDSA87(strings.NewReader(tc.text))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error containing %q", name, err, tc.want)
		}
	}
	if _, err := ParseKeySetMLDSA87(strings.NewReader("")); err != nil {
		t.Errorf("an empty file: %v", err)
	}
}

func ExampleKeyLineMLDSA87() {
	s, _ := NewMLDSASigner(make([]byte, 32), "https://auth.example.com")
	line := KeyLineMLDSA87(s.PublicKey())
	fmt.Println(strings.Fields(line)[0], len(line))
	// Output: tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU 3500
}
