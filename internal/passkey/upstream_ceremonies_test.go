package passkey_test

// Real authenticators' recorded responses from py_webauthn's test suite
// (testdata/py_webauthn/ceremonies.json), run as data against this
// verifier (G96). They are the one set of ceremonies here made by devices
// this repository does not control: YubiKeys, Apple and Android passkeys,
// TPMs and U2F keys. The verifier's expected verdict is derived from its own
// policy: ES256 only, user verification required, attestation ignored,
// the origin compared exactly.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/uppertoe/vps-scaffold-auth/internal/passkey"
)

type pyCeremony struct {
	File              string   `json:"file"`
	Name              string   `json:"name"`
	RPID              string   `json:"rp_id"`
	Origins           []string `json:"origins"`
	Challenge         string   `json:"challenge_b64url"`
	CredentialID      string   `json:"credential_id_b64url"`
	ClientDataJSON    string   `json:"clientDataJSON_b64url"`
	AttestationObject string   `json:"attestationObject_b64url"`
	AuthenticatorData string   `json:"authenticatorData_b64url"`
	Signature         string   `json:"signature_b64url"`
	COSEPublicKey     string   `json:"cose_public_key_b64url"`
	StoredSignCount   uint32   `json:"stored_sign_count"`
	UpstreamOK        bool     `json:"upstream_ok"`
}

func b64u(t *testing.T, s string) []byte {
	t.Helper()
	// The recorded values are base64url as the tests wrote them, some
	// padded and some in the standard alphabet; this decodes the test data,
	// not anything the verifier reads.
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b
		}
	}
	t.Fatalf("base64 %q does not decode", s[:min(len(s), 16)])
	return nil
}

// spkiOf is the SubjectPublicKeyInfo a browser reports for an ES256 COSE
// key, and the key's algorithm; for any other key it returns the algorithm
// and no SPKI.
func spkiOf(t *testing.T, cose []byte) (alg int, spki []byte) {
	t.Helper()
	var k map[int64]any
	if _, err := cbor.UnmarshalFirst(cose, &k); err != nil {
		t.Fatalf("COSE key: %v", err)
	}
	a, _ := k[3].(int64)
	if a != passkey.AlgES256 {
		return int(a), nil
	}
	x, _ := k[-2].([]byte)
	y, _ := k[-3].([]byte)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		t.Fatalf("ES256 key: %v", err)
	}
	spki, err = x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return int(a), spki
}

// originOf is the origin the client data names, when the test lists it.
func originOf(t *testing.T, cd []byte, listed []string) string {
	t.Helper()
	var m struct {
		Origin string `json:"origin"`
	}
	if err := json.Unmarshal(cd, &m); err != nil {
		t.Fatalf("client data: %v", err)
	}
	for _, o := range listed {
		if o == m.Origin {
			return o
		}
	}
	return listed[0]
}

func TestUpstreamRealAuthenticators(t *testing.T) {
	var f struct {
		Registrations   []pyCeremony `json:"registrations"`
		Authentications []pyCeremony `json:"authentications"`
	}
	readUpstream(t, "py_webauthn/ceremonies.json", &f)
	if len(f.Registrations) < 10 || len(f.Authentications) < 5 {
		t.Fatalf("read %d registrations and %d sign-ins", len(f.Registrations), len(f.Authentications))
	}
	accepted := 0
	for _, c := range f.Registrations {
		c := c
		t.Run("registration "+c.File+" "+c.Name, func(t *testing.T) {
			var ao struct {
				AuthData []byte `cbor:"authData"`
			}
			if err := cbor.Unmarshal(b64u(t, c.AttestationObject), &ao); err != nil {
				t.Fatalf("attestation object: %v", err)
			}
			ad := ao.AuthData
			idLen := int(binary.BigEndian.Uint16(ad[53:55]))
			alg, spki := spkiOf(t, ad[55+idLen:])
			cd := b64u(t, c.ClientDataJSON)
			rp := passkey.RelyingParty{ID: c.RPID, Origin: originOf(t, cd, c.Origins)}
			reg := passkey.Registration{CredentialID: b64u(t, c.CredentialID), ClientDataJSON: cd, AuthenticatorData: ad, PublicKey: spki, PublicKeyAlg: alg}
			ch := b64u(t, c.Challenge)
			_, err := rp.VerifyRegistration(reg, ch)
			_, errNoUV := passkey.WithoutUserVerification(rp).VerifyRegistration(reg, ch)
			uv := ad[32]&0x04 != 0
			switch {
			case alg != passkey.AlgES256:
				if !errors.Is(err, passkey.ErrKey) && !errors.Is(err, passkey.ErrNotVerified) {
					t.Errorf("a %d key: err %v, want a refusal of the key (or of the missing UV)", alg, err)
				}
			case !uv:
				if !errors.Is(err, passkey.ErrNotVerified) {
					t.Errorf("UV clear: err %v, want ErrNotVerified", err)
				}
				if errNoUV != nil {
					t.Errorf("a real ES256 registration is refused even with user verification lifted: %v (upstream_ok %v)", errNoUV, c.UpstreamOK)
				}
			default:
				if err != nil {
					t.Errorf("a real ES256 registration with UV is refused: %v (upstream_ok %v)", err, c.UpstreamOK)
				}
			}
			if errNoUV == nil {
				accepted++
			}
		})
	}
	for _, c := range f.Authentications {
		c := c
		t.Run("sign-in "+c.Name, func(t *testing.T) {
			alg, spki := spkiOf(t, b64u(t, c.COSEPublicKey))
			cd := b64u(t, c.ClientDataJSON)
			ad := b64u(t, c.AuthenticatorData)
			rp := passkey.RelyingParty{ID: c.RPID, Origin: originOf(t, cd, c.Origins)}
			as := passkey.Assertion{CredentialID: b64u(t, c.CredentialID), ClientDataJSON: cd, AuthenticatorData: ad, Signature: b64u(t, c.Signature)}
			ch := b64u(t, c.Challenge)
			_, err := rp.VerifyAssertion(as, ch, alg, spki, c.StoredSignCount)
			_, errNoUV := passkey.WithoutUserVerification(rp).VerifyAssertion(as, ch, alg, spki, c.StoredSignCount)
			uv := ad[32]&0x04 != 0
			if alg == passkey.AlgES256 {
				// The same real response, checked against a key it was not
				// made with, is refused for its signature.
				other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				wrong, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
				if _, err := passkey.WithoutUserVerification(rp).VerifyAssertion(as, ch, alg, wrong, c.StoredSignCount); !errors.Is(err, passkey.ErrSignature) {
					t.Errorf("a real sign-in checked against another key: err %v, want ErrSignature", err)
				}
			}
			switch {
			case alg != passkey.AlgES256:
				if !errors.Is(err, passkey.ErrKey) {
					t.Errorf("a %d key at sign-in: err %v, want ErrKey (the algorithm policy)", alg, err)
				}
			case !c.UpstreamOK && uv:
				if err == nil {
					t.Errorf("upstream refuses this sign-in, and so must this verifier")
				}
			case !uv:
				if !errors.Is(err, passkey.ErrNotVerified) {
					t.Errorf("UV clear: err %v, want ErrNotVerified", err)
				}
				// With UV lifted, the signature decides: a genuine one
				// verifies, and upstream's refusals for a wrong key stay
				// refused.
				if c.UpstreamOK && errNoUV != nil {
					t.Errorf("a real ES256 sign-in is refused with UV lifted: %v", errNoUV)
				}
				if c.Name == "test_raises_exception_on_incorrect_public_key" && errNoUV == nil {
					t.Errorf("a sign-in checked against the wrong key was accepted")
				}
			default:
				if (err == nil) != c.UpstreamOK {
					t.Errorf("accepted=%v, upstream_ok %v: %v", err == nil, c.UpstreamOK, err)
				}
			}
		})
	}
	t.Logf("%d of %d real registrations are accepted with user verification lifted", accepted, len(f.Registrations))
}
