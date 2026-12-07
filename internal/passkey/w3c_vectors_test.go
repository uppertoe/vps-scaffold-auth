package passkey_test

// The WebAuthn Level 3 test vectors (§16), run through the verifier. They are
// the one set of ceremonies here that this package's own generator did not
// make. testdata/README.md records their source and licence.
//
// The vectors are a registration and a sign-in with the same credential. The
// browser's getPublicKey() and getPublicKeyAlgorithm(), which the gateway's
// form posts, are not in them, so the test reads both from the COSE key in
// the attestation object, as a browser does. The attestation statement is
// not given to the verifier, as the gateway never reads it.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/uppertoe/vps-scaffold-auth/internal/passkey"
)

type w3cVectors struct {
	Source  string      `json:"source"`
	RPID    string      `json:"rpId"`
	Origin  string      `json:"origin"`
	Vectors []w3cVector `json:"vectors"`
}

type w3cVector struct {
	Section      string `json:"section"`
	Title        string `json:"title"`
	Registration struct {
		Challenge         hexBytes `json:"challenge"`
		CredentialID      hexBytes `json:"credential_id"`
		ClientDataJSON    hexBytes `json:"clientDataJSON"`
		AttestationObject hexBytes `json:"attestationObject"`
	} `json:"registration"`
	Authentication struct {
		Challenge         hexBytes `json:"challenge"`
		ClientDataJSON    hexBytes `json:"clientDataJSON"`
		AuthenticatorData hexBytes `json:"authenticatorData"`
		Signature         hexBytes `json:"signature"`
	} `json:"authentication"`
}

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	d, err := hex.DecodeString(s)
	*h = d
	return err
}

// w3cCeremony is a vector as the gateway would receive it.
type w3cCeremony struct {
	reg passkey.Registration
	// signIn is false when the credential is not ES256, so that no gateway
	// could hold a key to check the sign-in against.
	signIn    bool
	assertion passkey.Assertion
	key       []byte // the SPKI a browser would report, for an ES256 key
	count     uint32 // the counter in the registration's authenticator data
}

func loadW3CVectors(t *testing.T) (passkey.RelyingParty, []w3cVector, map[string]w3cCeremony) {
	t.Helper()
	b, err := os.ReadFile("testdata/w3c-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f w3cVectors
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) != 15 {
		t.Fatalf("the file holds %d vectors; the specification has 15", len(f.Vectors))
	}
	out := map[string]w3cCeremony{}
	for _, v := range f.Vectors {
		var ao struct {
			Fmt      string          `cbor:"fmt"`
			AttStmt  cbor.RawMessage `cbor:"attStmt"`
			AuthData []byte          `cbor:"authData"`
		}
		if err := cbor.Unmarshal(v.Registration.AttestationObject, &ao); err != nil {
			t.Fatalf("%s: attestation object: %v", v.Section, err)
		}
		ad := ao.AuthData
		if len(ad) < 55 {
			t.Fatalf("%s: authenticator data too short", v.Section)
		}
		idLen := int(binary.BigEndian.Uint16(ad[53:55]))
		var k map[int64]any
		if _, err := cbor.UnmarshalFirst(ad[55+idLen:], &k); err != nil {
			t.Fatalf("%s: COSE key: %v", v.Section, err)
		}
		alg, _ := k[3].(int64)
		c := w3cCeremony{
			reg: passkey.Registration{
				CredentialID:      v.Registration.CredentialID,
				ClientDataJSON:    v.Registration.ClientDataJSON,
				AuthenticatorData: ad,
				PublicKeyAlg:      int(alg),
			},
			count: binary.BigEndian.Uint32(ad[33:37]),
		}
		if alg == passkey.AlgES256 {
			x, _ := k[-2].([]byte)
			y, _ := k[-3].([]byte)
			pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
			if err != nil {
				t.Fatalf("%s: ES256 key: %v", v.Section, err)
			}
			if c.key, err = x509.MarshalPKIXPublicKey(pub); err != nil {
				t.Fatal(err)
			}
			c.reg.PublicKey = c.key
			c.signIn = true
			c.assertion = passkey.Assertion{
				CredentialID:      v.Registration.CredentialID,
				ClientDataJSON:    v.Authentication.ClientDataJSON,
				AuthenticatorData: v.Authentication.AuthenticatorData,
				Signature:         v.Authentication.Signature,
			}
		}
		out[v.Section] = c
	}
	return passkey.RelyingParty{ID: f.RPID, Origin: f.Origin}, f.Vectors, out
}

// w3cVerdicts runs each vector's registration and, for an ES256 credential,
// its sign-in, and gives the verdicts by section. A sign-in is run whether or
// not the registration was accepted, against the key the browser reports.
func w3cVerdicts(rp passkey.RelyingParty, vectors []w3cVector, cs map[string]w3cCeremony) map[string][2]string {
	got := map[string][2]string{}
	for _, v := range vectors {
		c := cs[v.Section]
		_, err := rp.VerifyRegistration(c.reg, v.Registration.Challenge)
		signIn := "not run"
		if c.signIn {
			_, aerr := rp.VerifyAssertion(c.assertion, v.Authentication.Challenge, passkey.AlgES256, c.key, c.count)
			signIn = verdict(aerr)
		}
		got[v.Section] = [2]string{verdict(err), signIn}
	}
	return got
}

func TestW3CVectors(t *testing.T) {
	rp, vectors, cs := loadW3CVectors(t)

	// Each vector's verdicts, registration then sign-in, with the reason.
	// The vectors' UV, BE and BS flags are random, so several have the
	// user-verified flag clear, which the gateway always refuses.
	want := map[string]struct {
		reg, signIn, why string
	}{
		"16.2":  {"ErrNotVerified", "ErrNotVerified", "UV is clear in both ceremonies"},
		"16.3":  {"ok", "ErrNotVerified", "the self attestation is not read; UV is clear at sign-in"},
		"16.4":  {"ErrClientData", "ErrClientData", `"crossOrigin": true is refused`},
		"16.5":  {"ErrClientData", "ErrClientData", "topOrigin is refused"},
		"16.6":  {"ErrNotVerified", "ok", "UV is clear at registration; the 1023-byte credential ID is accepted"},
		"16.7":  {"ok", "ok", "packed attestation, not read"},
		"16.8":  {"ErrNotVerified", "not run", "ES384: UV is clear, and the key is refused when UV is lifted"},
		"16.9":  {"ErrKey", "not run", "ES512 is not ES256"},
		"16.10": {"ErrKey", "not run", "RS256 is not ES256"},
		"16.11": {"ErrNotVerified", "not run", "Ed25519: UV is clear, and the key is refused when UV is lifted"},
		"16.12": {"ErrNotVerified", "not run", "Ed448: UV is clear, and the key is refused when UV is lifted"},
		"16.13": {"ok", "ok", "TPM attestation, not read"},
		"16.14": {"ok", "ErrNotVerified", "the android-key attestation is not read; UV is clear at sign-in"},
		"16.15": {"ErrNotVerified", "ErrNotVerified", "UV is clear in both ceremonies"},
		"16.16": {"ErrNotVerified", "ErrNotVerified", "UV is clear in both ceremonies (U2F)"},
	}
	got := w3cVerdicts(rp, vectors, cs)
	for _, v := range vectors {
		w, ok := want[v.Section]
		if !ok {
			t.Errorf("%s (%s) has no expected verdict", v.Section, v.Title)
			continue
		}
		if g := got[v.Section]; g != [2]string{w.reg, w.signIn} {
			t.Errorf("%s (%s): registration %s, sign-in %s; want %s, %s (%s)",
				v.Section, v.Title, g[0], g[1], w.reg, w.signIn, w.why)
		}
	}

	// With only the user-verified check lifted, every ES256 vector but the
	// two cross-origin ones passes both ceremonies, so the parsing and the
	// signature checks agree with the specification. Nothing is re-signed.
	t.Run("without user verification", func(t *testing.T) {
		want := map[string][2]string{
			"16.2": {"ok", "ok"}, "16.3": {"ok", "ok"}, "16.6": {"ok", "ok"}, "16.7": {"ok", "ok"},
			"16.13": {"ok", "ok"}, "16.14": {"ok", "ok"}, "16.15": {"ok", "ok"}, "16.16": {"ok", "ok"},
			"16.4": {"ErrClientData", "ErrClientData"}, "16.5": {"ErrClientData", "ErrClientData"},
			"16.8": {"ErrKey", "not run"}, "16.9": {"ErrKey", "not run"}, "16.10": {"ErrKey", "not run"},
			"16.11": {"ErrKey", "not run"}, "16.12": {"ErrKey", "not run"},
		}
		got := w3cVerdicts(passkey.WithoutUserVerification(rp), vectors, cs)
		for _, v := range vectors {
			if g, w := got[v.Section], want[v.Section]; g != w {
				t.Errorf("%s (%s): registration %s, sign-in %s; want %s, %s", v.Section, v.Title, g[0], g[1], w[0], w[1])
			}
		}
	})
}
