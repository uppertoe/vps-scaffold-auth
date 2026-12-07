package passkey_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/passkey"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
)

// The algorithm policy accepts ES256 alone. Every other COSE algorithm a
// browser could report is refused, including the ones WebAuthn defines and
// ML-DSA (RFC 9964), which no browser offers yet.
func TestAlgorithmPolicy(t *testing.T) {
	if !passkey.Allowed(passkey.AlgES256) {
		t.Error("ES256 (-7) is not allowed")
	}
	for _, alg := range []int{0, -8, -35, -36, -37, -257, -48, -49, -50, -9, -19, 7, 1} {
		if passkey.Allowed(alg) {
			t.Errorf("algorithm %d is allowed", alg)
		}
	}
}

// A passkey whose stored algorithm has left the policy is refused at sign-in
// with ErrAlgorithm (an ErrKey), even with a ceremony that would otherwise
// verify, so removing an algorithm from the policy refuses every passkey
// stored with it.
func TestSignInRefusesAnAlgorithmOutsideThePolicy(t *testing.T) {
	a, cred := registered(t)
	for _, alg := range []int{0, -8, -35, -257, -50} {
		ch := challenge()
		if _, err := rp.VerifyAssertion(a.SignIn(rp.ID, rp.Origin, ch), ch, alg, cred.PublicKey, 0); !errors.Is(err, passkey.ErrAlgorithm) || !errors.Is(err, passkey.ErrKey) {
			t.Errorf("stored algorithm %d: %v, want ErrAlgorithm, an ErrKey", alg, err)
		}
	}
	// The same ceremony with the stored ES256 verifies.
	ch := challenge()
	if _, err := rp.VerifyAssertion(a.SignIn(rp.ID, rp.Origin, ch), ch, cred.Alg, cred.PublicKey, 0); err != nil {
		t.Fatalf("stored ES256: %v", err)
	}
}

// Registration offers ES256 alone, and a browser that reports another
// algorithm for the same key is refused with ErrKey.
func TestRegistrationRefusesAnAlgorithmOutsideThePolicy(t *testing.T) {
	a := passkeytest.New()
	for _, alg := range []int{0, -8, -257, -50} {
		ch := challenge()
		reg := a.Register(rp.ID, rp.Origin, ch, []byte("handle"))
		reg.PublicKeyAlg = alg
		if _, err := rp.VerifyRegistration(reg, ch); !errors.Is(err, passkey.ErrKey) {
			t.Errorf("reported algorithm %d: %v, want ErrKey", alg, err)
		}
	}
}

// A browser that reports ES256 for a COSE key that names another algorithm
// is refused with ErrKey: the algorithm stored is the key's own. The COSE key
// is not signed at registration, so the test rewrites its algorithm in place.
func TestRegistrationRefusesAKeyOfAnotherAlgorithm(t *testing.T) {
	a := passkeytest.New()
	es256 := []byte{0xa5, 0x01, 0x02, 0x03, 0x26}  // map(5), kty: EC2, alg: -7
	for _, alg := range []byte{0x27, 0x38, 0x22} { // -8, -25, -3
		ch := challenge()
		reg := a.Register(rp.ID, rp.Origin, ch, []byte("handle"))
		i := bytes.Index(reg.AuthenticatorData, es256)
		if i < 0 {
			t.Fatal("the COSE key was not found in authenticatorData")
		}
		reg.AuthenticatorData = append([]byte(nil), reg.AuthenticatorData...)
		reg.AuthenticatorData[i+4] = alg
		if _, err := rp.VerifyRegistration(reg, ch); !errors.Is(err, passkey.ErrKey) {
			t.Errorf("COSE algorithm byte %#x reported as ES256: %v, want ErrKey", alg, err)
		}
	}
	// The same registration, unaltered, is accepted with ES256 stored.
	ch := challenge()
	cred, err := rp.VerifyRegistration(a.Register(rp.ID, rp.Origin, ch, []byte("handle")), ch)
	if err != nil || cred.Alg != passkey.AlgES256 {
		t.Fatalf("ES256 registration: %+v, %v", cred, err)
	}
}

// Withdrawing ES256 from the policy, the one-line change a later release
// would make, refuses every passkey stored with it at sign-in and refuses
// new ES256 registrations, with nothing else changed.
func TestWithdrawingAnAlgorithmRefusesItsPasskeys(t *testing.T) {
	a, cred := registered(t)
	restore := passkey.SetPolicy()
	t.Cleanup(restore)
	ch := challenge()
	if _, err := rp.VerifyAssertion(a.SignIn(rp.ID, rp.Origin, ch), ch, cred.Alg, cred.PublicKey, 0); !errors.Is(err, passkey.ErrAlgorithm) || !errors.Is(err, passkey.ErrKey) {
		t.Errorf("sign-in after ES256 was withdrawn: %v, want ErrAlgorithm, an ErrKey", err)
	}
	ch = challenge()
	if _, err := rp.VerifyRegistration(passkeytest.New().Register(rp.ID, rp.Origin, ch, []byte("handle")), ch); !errors.Is(err, passkey.ErrKey) {
		t.Errorf("registration after ES256 was withdrawn: %v, want ErrKey", err)
	}
	restore()
	ch = challenge()
	if _, err := rp.VerifyAssertion(a.SignIn(rp.ID, rp.Origin, ch), ch, cred.Alg, cred.PublicKey, 0); err != nil {
		t.Errorf("sign-in with ES256 restored: %v", err)
	}
}

// SetPolicy is exported so that the server's tests can withdraw an algorithm,
// but only tests may call it: no other Go file in the module names it, apart
// from its definition.
func TestOnlyTestsSetThePolicy(t *testing.T) {
	root := filepath.Join("..", "..")
	definition := filepath.Join(root, "internal", "passkey", "passkey.go")
	seen := false
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if path == definition {
			seen = bytes.Contains(b, []byte("func SetPolicy("))
			return nil
		}
		if bytes.Contains(b, []byte("SetPolicy(")) {
			t.Errorf("%s calls SetPolicy outside a test", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !seen {
		t.Fatal("the walk did not find SetPolicy's definition, so it searched nothing")
	}
}
