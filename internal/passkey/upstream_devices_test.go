package passkey_test

// More real authenticators' recorded responses, from SimpleWebAuthn,
// go-webauthn and fido2-net-lib (testdata/<project>/ceremonies.json), run as
// data against this verifier (G96). They add the platform and
// password-manager passkeys that matter most for lock-out: Touch ID through
// Chrome on a Mac, 1Password (backup eligible and backed up), Windows Hello,
// Android, and an Android sign-in carrying an extension. The gateway asks for
// attestation "none" and reads only the authenticator data and the COSE key,
// so a capture's attestation statement is ignored and its format decides
// nothing here. Each capture's expected verdict is this verifier's: accepted
// when the person was verified; refused for that alone (ErrNotVerified) when
// the user-verified flag is clear, and accepted once that check is lifted in
// the test binary. Any other refusal of a real ES256 capture would lock a
// real device out, and fails the test.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"

	"github.com/uppertoe/vps-scaffold-auth/internal/passkey"
)

type deviceCeremony struct {
	pyCeremony
	Line   int    `json:"line"`
	Device string `json:"device"`
	Fmt    string `json:"fmt"`
	AAGUID string `json:"aaguid"`
	Note   string `json:"note"`
}

const (
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
)

func TestUpstreamRealDevices(t *testing.T) {
	files := map[string]struct{ regs, signIns int }{
		"simplewebauthn/ceremonies.json": {15, 5},
		"go-webauthn/ceremonies.json":    {10, 0},
		"fido2-net-lib/ceremonies.json":  {6, 0},
	}
	synced := 0
	for file, want := range files {
		var f struct {
			Commit          string           `json:"commit"`
			Licence         string           `json:"licence"`
			Copyright       string           `json:"copyright"`
			Registrations   []deviceCeremony `json:"registrations"`
			Authentications []deviceCeremony `json:"authentications"`
		}
		readUpstream(t, file, &f)
		if f.Commit == "" || f.Licence == "" || f.Copyright == "" {
			t.Fatalf("%s: the source commit, licence and copyright must be recorded", file)
		}
		if len(f.Registrations) != want.regs || len(f.Authentications) != want.signIns {
			t.Fatalf("%s: read %d registrations and %d sign-ins, want %d and %d", file, len(f.Registrations), len(f.Authentications), want.regs, want.signIns)
		}
		for _, c := range f.Registrations {
			c := c
			t.Run("registration "+file+" "+c.Device+" "+c.File, func(t *testing.T) {
				var ao struct {
					AuthData []byte `cbor:"authData"`
				}
				if err := cbor.Unmarshal(b64u(t, c.AttestationObject), &ao); err != nil {
					t.Fatalf("attestation object: %v", err)
				}
				ad := ao.AuthData
				idLen := int(binary.BigEndian.Uint16(ad[53:55]))
				alg, spki := spkiOf(t, ad[55+idLen:])
				if alg != passkey.AlgES256 {
					t.Fatalf("a %d key: only ES256 captures belong here", alg)
				}
				cd := b64u(t, c.ClientDataJSON)
				rp := passkey.RelyingParty{ID: c.RPID, Origin: originOf(t, cd, c.Origins)}
				reg := passkey.Registration{CredentialID: b64u(t, c.CredentialID), ClientDataJSON: cd, AuthenticatorData: ad, PublicKey: spki, PublicKeyAlg: alg}
				ch := b64u(t, c.Challenge)
				_, err := rp.VerifyRegistration(reg, ch)
				cred, errNoUV := passkey.WithoutUserVerification(rp).VerifyRegistration(reg, ch)
				if errNoUV != nil {
					t.Fatalf("a real ES256 registration (%s, %s) is refused with only user verification lifted: %v", c.Device, c.Fmt, errNoUV)
				}
				if ad[32]&flagUV != 0 {
					if err != nil {
						t.Errorf("a verified real registration (%s) is refused: %v", c.Device, err)
					}
				} else if !errors.Is(err, passkey.ErrNotVerified) {
					t.Errorf("user verification clear (%s): err %v, want ErrNotVerified and nothing else", c.Device, err)
				}
				if cred.Synced != (ad[32]&flagBE != 0) {
					t.Errorf("Synced %v, but the backup-eligible flag is %v", cred.Synced, ad[32]&flagBE != 0)
				}
				if ad[32]&flagBS != 0 {
					synced++
				}
			})
		}
		for _, c := range f.Authentications {
			c := c
			t.Run("sign-in "+file+" "+c.Name, func(t *testing.T) {
				cd := b64u(t, c.ClientDataJSON)
				ad := b64u(t, c.AuthenticatorData)
				rp := passkey.RelyingParty{ID: c.RPID, Origin: originOf(t, cd, c.Origins)}
				as := passkey.Assertion{CredentialID: b64u(t, c.CredentialID), ClientDataJSON: cd, AuthenticatorData: ad, Signature: b64u(t, c.Signature)}
				ch := b64u(t, c.Challenge)
				other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				wrong, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
				// Every check before the signature passes: checked against
				// a key it was not made with, the sign-in is refused for its
				// signature and nothing else.
				if _, err := passkey.WithoutUserVerification(rp).VerifyAssertion(as, ch, passkey.AlgES256, wrong, c.StoredSignCount); !errors.Is(err, passkey.ErrSignature) {
					t.Fatalf("a real sign-in (%s) against another key: err %v, want ErrSignature", c.Note, err)
				}
				if c.COSEPublicKey == "" {
					return // the upstream test records no key
				}
				alg, spki := spkiOf(t, b64u(t, c.COSEPublicKey))
				_, err = rp.VerifyAssertion(as, ch, alg, spki, c.StoredSignCount)
				_, errNoUV := passkey.WithoutUserVerification(rp).VerifyAssertion(as, ch, alg, spki, c.StoredSignCount)
				if c.Note == keyFromAnotherCredential {
					if !errors.Is(errNoUV, passkey.ErrSignature) {
						t.Errorf("checked against the key the upstream test pairs it with, which is another credential's: err %v, want ErrSignature", errNoUV)
					}
					return
				}
				if errNoUV != nil {
					t.Fatalf("a real ES256 sign-in (%s) is refused with only user verification lifted: %v", c.Note, errNoUV)
				}
				if ad[32]&flagUV != 0 {
					if err != nil {
						t.Errorf("a verified real sign-in is refused: %v", err)
					}
				} else if !errors.Is(err, passkey.ErrNotVerified) {
					t.Errorf("user verification clear: err %v, want ErrNotVerified and nothing else", err)
				}
			})
		}
	}
	if synced == 0 {
		t.Error("no real registration sets the backed-up flag, so the synced-passkey case is not covered")
	}
}

// keyFromAnotherCredential marks the one sign-in whose upstream test pairs it
// with a different credential's key.
const keyFromAnotherCredential = "an Android app sign-in carrying the devicePubKey extension; the test pairs it with another credential's key"
