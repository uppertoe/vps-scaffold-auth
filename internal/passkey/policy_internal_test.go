package passkey

import (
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
	if _, err := matchKey(mldsa87, nil, nil); !errors.Is(err, ErrKey) {
		t.Errorf("matchKey: %v, want ErrKey", err)
	}
	if err := verifySignature(mldsa87, nil, nil, nil); !errors.Is(err, ErrKey) {
		t.Errorf("verifySignature: %v, want ErrKey", err)
	}
}
