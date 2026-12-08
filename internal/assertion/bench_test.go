package assertion

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"testing"
	"time"
)

// The cost of each assertion, minted and verified, for docs/benchmarks.md.
// Run with -cpu 1 -benchmem. The identity is a long but plausible one, so
// the claims are near their usual largest.

const (
	benchSub   = "firstname.lastname@health.example.org.au"
	benchRoles = "user,admin,editor,viewer"
)

var benchNow = time.Unix(1_800_000_000, 0)

func BenchmarkMintEd25519(b *testing.B) {
	s, _ := NewSigner(make([]byte, 32), "https://auth.example.org")
	b.ReportAllocs()
	for b.Loop() {
		mustMint(s.Mint("caffeine", benchSub, benchRoles, "person", "", benchNow))
	}
}

func BenchmarkMintMLDSA87(b *testing.B) {
	s, _ := NewMLDSASigner(make([]byte, 32), "https://auth.example.org")
	b.ReportAllocs()
	for b.Loop() {
		mustMint(s.Mint("caffeine", benchSub, benchRoles, "person", "", benchNow))
	}
}

// A cache hit: the same claims within the reuse window.
func BenchmarkMintMLDSA87Cached(b *testing.B) {
	s, _ := NewMLDSASigner(make([]byte, 32), "https://auth.example.org")
	c := NewNoteCache(s)
	mustMint(c.Mint("caffeine", benchSub, benchRoles, "person", "", benchNow))
	b.ReportAllocs()
	for b.Loop() {
		mustMint(c.Mint("caffeine", benchSub, benchRoles, "person", "", benchNow))
	}
}

// Verifying the signature alone, as an app does for each note it has not
// seen before.
func BenchmarkVerifyEd25519(b *testing.B) {
	s, _ := NewSigner(make([]byte, 32), "https://auth.example.org")
	tok := mustMint(s.Mint("caffeine", benchSub, benchRoles, "person", "", benchNow))
	in, sig := splitSigned(b, tok)
	b.ReportAllocs()
	for b.Loop() {
		if !ed25519.Verify(s.PublicKey(), in, sig) {
			b.Fatal("does not verify")
		}
	}
}

func BenchmarkVerifyMLDSA87(b *testing.B) {
	s, _ := NewMLDSASigner(make([]byte, 32), "https://auth.example.org")
	tok := mustMint(s.Mint("caffeine", benchSub, benchRoles, "person", "", benchNow))
	in, sig := splitSigned(b, tok)
	pub, _ := mldsa.NewPublicKey(mldsa.MLDSA87(), s.PublicKey())
	b.ReportAllocs()
	for b.Loop() {
		if err := mldsa.Verify(pub, in, sig, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func splitSigned(b *testing.B, tok string) (in, sig []byte) {
	b.Helper()
	i := len(tok)
	for i > 0 && tok[i-1] != '.' {
		i--
	}
	sig, err := b64.DecodeString(tok[i:])
	if err != nil {
		b.Fatal(err)
	}
	return []byte(tok[:i-1]), sig
}
