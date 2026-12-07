package passkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"
)

// An algorithm listed in the policy without a key check and a signature
// check is still refused: listing ML-DSA-87 (-50) before it is implemented
// cannot let a passkey through.
func TestAnAllowedAlgorithmWithoutAnImplementationIsRefused(t *testing.T) {
	const mldsa87 = -50
	saved := allowedAlgs
	t.Cleanup(func() { allowedAlgs = saved })
	allowedAlgs = []int{mldsa87}
	if !Allowed(mldsa87) {
		t.Fatal("the policy did not take the test's algorithm")
	}
	if _, _, err := matchKey(mldsa87, nil, nil); !errors.Is(err, ErrKey) {
		t.Errorf("matchKey: %v, want ErrKey", err)
	}
	if err := verifySignature(mldsa87, nil, nil, nil); !errors.Is(err, ErrKey) {
		t.Errorf("verifySignature: %v, want ErrKey", err)
	}
}

// matchKey returns the COSE key's own algorithm, and refuses a key whose
// algorithm is not the one it is asked to check, so the algorithm stored at
// registration is the one the key was checked under.
func TestMatchKeyReturnsTheKeysOwnAlgorithm(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecdh, err := priv.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	raw := ecdh.Bytes()
	cose := func(alg int64) []byte {
		b, err := coseEncode.Marshal(coseEC2{Kty: coseKtyEC2, Alg: alg, Crv: coseCrvP256, X: raw[1:33], Y: raw[33:65]})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	got, rest, err := matchKey(AlgES256, cose(AlgES256), spki)
	if err != nil || got != AlgES256 || len(rest) != 0 {
		t.Fatalf("ES256 key: alg %d, rest %x, err %v", got, rest, err)
	}
	for _, alg := range []int64{-8, -35, -36, -257, -50, 0} {
		if got, _, err := matchKey(AlgES256, cose(alg), spki); !errors.Is(err, ErrKey) {
			t.Errorf("COSE key of algorithm %d checked as ES256: alg %d, err %v, want ErrKey", alg, got, err)
		}
	}
}
