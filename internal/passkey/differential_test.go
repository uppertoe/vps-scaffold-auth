package passkey_test

// The differential test runs go-webauthn (github.com/go-webauthn/webauthn), a
// maintained general WebAuthn library, beside this package's verifier, on the
// recorded corpus and on mutations of every field of a genuine registration
// and sign-in. The library is configured as the gateway is: the same relying
// party ID and origin, user verification required, attestation "none", ES256
// as the only algorithm, and no cross-origin ceremonies. The two must agree on
// accepting or refusing every input.
//
// Where they disagree on purpose, the case is in byDesign below with the
// reason, as a test of the input written independently of both verifiers. A
// disagreement that no listed reason explains fails the test, and so does a
// listed reason that no case exercises, so the list cannot go stale.
//
// go-webauthn is imported only by this file and by fuzz targets in it. The
// gateway binary does not link it: `go version -m` on a build lists no
// go-webauthn module.
//
//	go test ./internal/passkey -run TestDifferential -v
//	go test ./internal/passkey -run '^$' -fuzz '^FuzzDifferentialSignIn$' -fuzztime 60s

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/uppertoe/vps-scaffold-auth/internal/passkey"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
)

// reference is go-webauthn configured as the gateway's verifier is.
var reference = sync.OnceValue(func() *webauthn.WebAuthn {
	w, err := webauthn.New(&webauthn.Config{
		RPID:                  rp.ID,
		RPDisplayName:         "Sign-in",
		RPOrigins:             []string{rp.Origin},
		RPAllowCrossOrigin:    false,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
	})
	if err != nil {
		panic(err)
	}
	return w
})

// refHandle and refCredID stand in for what the gateway looks up by itself:
// go-webauthn needs a user handle and a credential ID to find the stored key,
// and the verifier is handed the stored key directly.
var (
	refHandle = []byte("user-handle")
	refCredID = []byte("credential-id")
	es256Only = []protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: -7}}
)

type refUser struct{ creds []webauthn.Credential }

func (u refUser) WebAuthnID() []byte                         { return refHandle }
func (u refUser) WebAuthnName() string                       { return "person" }
func (u refUser) WebAuthnDisplayName() string                { return "Person" }
func (u refUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// refRegister gives go-webauthn's verdict on a registration. The verifier is
// posted getAuthenticatorData(); go-webauthn reads the attestation object, so
// the authenticator data is wrapped in the one an authenticator writes for
// attestation "none". getPublicKey() and its algorithm are posted to both.
func refRegister(c corpusCase) error {
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": c.AuthenticatorData})
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{
		"id": enc(c.CredentialID), "rawId": enc(c.CredentialID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":     enc(c.ClientDataJSON),
			"attestationObject":  enc(att),
			"authenticatorData":  enc(c.AuthenticatorData),
			"publicKey":          enc(c.PublicKey),
			"publicKeyAlgorithm": c.PublicKeyAlg,
		},
	})
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return err
	}
	_, err = reference().CreateCredential(refUser{}, webauthn.SessionData{
		Challenge: enc(c.Challenge), UserID: refHandle,
		UserVerification: protocol.VerificationRequired, CredParams: es256Only,
	}, parsed)
	return err
}

// errCloneWarning is go-webauthn's counter verdict as an error. The library
// accepts a sign-in whose counter has not advanced and sets CloneWarning for
// the caller to act on; the gateway refuses it, so the reference does too.
var errCloneWarning = errors.New("go-webauthn: clone warning")

// refSignIn gives go-webauthn's verdict on a sign-in against the stored key,
// written as the COSE key go-webauthn stores. Two inputs the verifier does
// not take are set so that they cannot refuse a sign-in by themselves: the
// stored credential's backup-eligible flag is the one the sign-in reports
// (see byDesign: the gateway does not compare it), and the user handle and
// credential ID are the ones go-webauthn looks up.
func refSignIn(c corpusCase) error {
	cose := coseFromSPKI(c.StoredKey)
	var be bool
	if len(c.AuthenticatorData) > 32 {
		be = c.AuthenticatorData[32]&0x08 != 0
	}
	user := refUser{creds: []webauthn.Credential{{
		ID: refCredID, PublicKey: cose,
		Flags:         webauthn.CredentialFlags{UserPresent: true, UserVerified: true, BackupEligible: be},
		Authenticator: webauthn.Authenticator{SignCount: c.StoredCount},
	}}}
	body, _ := json.Marshal(map[string]any{
		"id": enc(refCredID), "rawId": enc(refCredID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    enc(c.ClientDataJSON),
			"authenticatorData": enc(c.AuthenticatorData),
			"signature":         enc(c.Signature),
			"userHandle":        enc(refHandle),
		},
	})
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return err
	}
	cred, err := reference().ValidateDiscoverableLogin(func(_, _ []byte) (webauthn.User, error) { return user, nil },
		webauthn.SessionData{Challenge: enc(c.Challenge), UserVerification: protocol.VerificationRequired}, parsed)
	if err != nil {
		return err
	}
	if cred.Authenticator.CloneWarning {
		return errCloneWarning
	}
	return nil
}

// coseFromSPKI writes a stored SubjectPublicKeyInfo as the COSE EC2 key
// go-webauthn stores. Bytes that are not an elliptic-curve key are passed
// through unchanged, for go-webauthn to refuse.
func coseFromSPKI(spki []byte) []byte {
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return spki
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return spki
	}
	crv, alg := int64(1), int64(-7)
	switch pub.Curve {
	case elliptic.P384():
		crv, alg = 2, -35
	case elliptic.P521():
		crv, alg = 3, -36
	}
	pt, err := pub.Bytes() // 0x04 || x || y
	if err != nil {
		return spki
	}
	size := len(pt) / 2
	b, _ := cbor.Marshal(map[int64]any{1: 2, 3: alg, -1: crv, -2: pt[1 : 1+size], -3: pt[1+size:]})
	return b
}

// ours gives this package's verdict, as accept or refuse.
func ours(c corpusCase) error {
	switch c.Kind {
	case "register":
		_, err := rp.VerifyRegistration(passkey.Registration{
			CredentialID: c.CredentialID, ClientDataJSON: c.ClientDataJSON,
			AuthenticatorData: c.AuthenticatorData, PublicKey: c.PublicKey, PublicKeyAlg: c.PublicKeyAlg,
		}, c.Challenge)
		return err
	default:
		_, err := rp.VerifyAssertion(passkey.Assertion{
			CredentialID: refCredID, ClientDataJSON: c.ClientDataJSON, AuthenticatorData: c.AuthenticatorData,
			Signature: c.Signature, UserHandle: refHandle,
		}, c.Challenge, passkey.AlgES256, c.StoredKey, c.StoredCount)
		return err
	}
}

func theirs(c corpusCase) error {
	if c.Kind == "register" {
		return refRegister(c)
	}
	return refSignIn(c)
}

// A disagreement is one of these when its test holds of the input. Each says
// which way the verifiers disagree: weAccept is true when this package
// accepts what go-webauthn refuses.
type disagreement struct {
	name     string
	weAccept bool
	why      string
	applies  func(c corpusCase) bool
}

// byDesign lists every way the two verifiers disagree on purpose. Each test
// reads the input itself, without either verifier's parser. A reason in which
// this package accepts what go-webauthn refuses also requires that the rest
// of the input is acceptable by the fuzz targets' own tests (the client data,
// the head of the authenticator data, the key and the signature), so that it
// cannot hide an acceptance for some other cause.
//
// Two of go-webauthn's checks are given inputs that cannot refuse, because
// the verifier does not take what they compare: the stored credential's
// backup-eligible flag is set to the one the sign-in reports (the gateway
// records it at registration to describe the passkey, and does not compare it
// later), and the user handle and credential ID are the ones go-webauthn looks
// up (the gateway finds the stored key by credential ID before calling the
// verifier). go-webauthn's clone warning, which it leaves to the caller, is
// read as a refusal, as the gateway refuses a counter that has not advanced.
var byDesign = []disagreement{
	// This package refuses what go-webauthn accepts.
	{
		name: "a client data member named twice is refused",
		why: "A member named twice would be read last-wins, by both verifiers' JSON readers. A browser never " +
			"writes one, so the gateway refuses the object rather than choose a reading; go-webauthn reads the " +
			"last.",
		applies: func(c corpusCase) bool {
			return len(c.ClientDataJSON) > 0 && passkey.DuplicateMember(c.ClientDataJSON)
		},
	},
	{
		name: "the origin is compared exactly",
		why: "The sign-in pages are served from one origin, and the browser writes it in one form. go-webauthn " +
			"compares origins as URLs, ignoring case, a default port, a path and user information; the gateway " +
			"compares the string, so no second spelling is accepted.",
		applies: func(c corpusCase) bool {
			raw, ok := exactMember(c.ClientDataJSON, "origin")
			var o string
			return ok && json.Unmarshal([]byte(raw), &o) == nil && o != rp.Origin
		},
	},
	{
		name: "a topOrigin member is refused in any form",
		why: "topOrigin is present only when the ceremony runs in a cross-origin iframe, which the sign-in pages " +
			"forbid (frame-ancestors 'none'). go-webauthn ignores an empty topOrigin; the gateway refuses the " +
			"member whatever its value, except null, which a browser never writes and both read as absent.",
		applies: func(c corpusCase) bool {
			v, ok := exactMember(c.ClientDataJSON, "topOrigin")
			return ok && v != "null"
		},
	},
	{
		name: "client data member names are matched exactly",
		why: "Go's encoding/json matches member names without regard to case, so go-webauthn reads \"Type\" as " +
			"\"type\". The gateway reads each member by its exact name and refuses one whose name differs from a " +
			"member it reads only in case.",
		applies: func(c corpusCase) bool {
			for _, name := range memberNames(c.ClientDataJSON) {
				for _, want := range []string{"type", "challenge", "origin", "crossOrigin", "topOrigin"} {
					if name != want && strings.EqualFold(name, want) {
						return true
					}
				}
			}
			return false
		},
	},
	{
		name: "the reported algorithm must be ES256",
		why: "The registration form posts getPublicKeyAlgorithm(), and the gateway requires ES256. go-webauthn " +
			"does not read it, and checks only the algorithm in the COSE key.",
		applies: func(c corpusCase) bool { return c.Kind == "register" && c.PublicKeyAlg != passkey.AlgES256 },
	},
	{
		name: "the reported key must be the COSE key",
		why: "The gateway stores the key the browser reports from getPublicKey(), so it requires that key to be " +
			"a P-256 key and the one in the authenticator data. go-webauthn does not read the reported key.",
		applies: func(c corpusCase) bool {
			if c.Kind != "register" {
				return false
			}
			x, y, ok := spkiPoint(c.PublicKey)
			if !ok {
				return true
			}
			cx, cy, ok := genericCOSEPoint(c.AuthenticatorData)
			return ok && (!bytes.Equal(x, cx) || !bytes.Equal(y, cy))
		},
	},
	{
		name: "the COSE key must be canonical ES256 on P-256",
		why: "At registration go-webauthn checks only the COSE key's algorithm, and parses the rest of the key " +
			"only when it verifies a signature, so it accepts a key with another curve, a key ID, another order " +
			"or encoding, or a point off the curve. The gateway requires the canonical CTAP2 encoding of an " +
			"ES256 key on P-256, as Apple's and Google's passkeys write it.",
		applies: func(c corpusCase) bool {
			if c.Kind != "register" {
				return false
			}
			_, _, ok := spkiPoint(c.PublicKey)
			return ok && !coseMatchesSPKI(c.AuthenticatorData, c.PublicKey)
		},
	},
	{
		name: "extension data is held to the COSE key's CBOR limits",
		why: "Both verifiers require exactly one CBOR map after the head or the key when the extensions flag " +
			"is set. The gateway reads it with the COSE key's strict options, so it refuses a map nested more " +
			"than four deep or with more than sixteen pairs, and CBOR null or undefined, which go-webauthn " +
			"decodes as an empty map. No authenticator writes extension outputs of that shape.",
		applies: func(c corpusCase) bool {
			ad := c.AuthenticatorData
			if len(ad) < 37 || ad[32]&0x80 == 0 {
				return false
			}
			rest := ad[37:]
			if c.Kind == "register" {
				if len(ad) < 55 {
					return false
				}
				idLen := int(binary.BigEndian.Uint16(ad[53:55]))
				if len(ad) < 55+idLen+77 {
					return false
				}
				rest = ad[55+idLen+77:]
			}
			return oneCBORMap(rest) && !withinCOSELimits(rest)
		},
	},

	// This package accepts what go-webauthn refuses.
	{
		name:     "tokenBinding is not read",
		weAccept: true,
		why: "Token binding was withdrawn from browsers, and the gateway does not read the member. go-webauthn " +
			"refuses a tokenBinding without a valid status. Nothing in it is trusted by either verifier.",
		applies: func(c corpusCase) bool {
			v, ok := exactMember(c.ClientDataJSON, "tokenBinding")
			if !ok {
				return false
			}
			var tb struct{ Status string }
			_ = json.Unmarshal([]byte(v), &tb)
			valid := tb.Status == "present" || tb.Status == "supported" || tb.Status == "not-supported"
			return !valid && otherwiseAcceptable(c)
		},
	},
	{
		name:     "the attested-data flag is not read at sign-in",
		weAccept: true,
		why: "At sign-in the gateway requires the authenticator data to end after the 37-byte head, or after " +
			"one extension map when the extensions flag is set, whatever the attested-data flag says. " +
			"go-webauthn takes that flag to announce attested credential data, and refuses a sign-in that " +
			"sets it without any. The flag is signed by the registered key, and the gateway reads nothing " +
			"from it.",
		applies: func(c corpusCase) bool {
			ad := c.AuthenticatorData
			if c.Kind != "sign-in" || len(ad) < 37 || ad[32]&0x40 == 0 {
				return false
			}
			flags, rest := ad[32], ad[37:]
			wellFormed := flags&0x80 == 0 && len(rest) == 0 || flags&0x80 != 0 && oneCBORMap(rest) && withinCOSELimits(rest)
			return wellFormed && otherwiseAcceptable(c)
		},
	},
}

// exactMember returns the raw JSON of the member of the client data with
// exactly this name. A repeated member is read as encoding/json reads it, the
// last one winning.
func exactMember(cd []byte, name string) (string, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(cd, &m) != nil {
		return "", false
	}
	v, ok := m[name]
	return string(v), ok
}

func memberNames(cd []byte) []string {
	var m map[string]json.RawMessage
	if json.Unmarshal(cd, &m) != nil {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// spkiPoint returns the coordinates of a P-256 SubjectPublicKeyInfo.
func spkiPoint(spki []byte) (x, y []byte, ok bool) {
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, nil, false
	}
	pub, isEC := k.(*ecdsa.PublicKey)
	if !isEC || pub.Curve != elliptic.P256() {
		return nil, nil, false
	}
	pt, err := pub.Bytes()
	if err != nil {
		return nil, nil, false
	}
	return pt[1:33], pt[33:65], true
}

// genericCOSEPoint reads the x and y labels of the COSE key in registration
// data with a lenient generic decoder, as any CBOR library would.
func genericCOSEPoint(ad []byte) (x, y []byte, ok bool) {
	if len(ad) < 55 {
		return nil, nil, false
	}
	idLen := int(binary.BigEndian.Uint16(ad[53:55]))
	if len(ad) < 55+idLen {
		return nil, nil, false
	}
	var m map[int64]any
	if _, err := cbor.UnmarshalFirst(ad[55+idLen:], &m); err != nil {
		return nil, nil, false
	}
	x, okX := m[-2].([]byte)
	y, okY := m[-3].([]byte)
	return x, y, okX && okY
}

// oneCBORMap reports whether b is exactly one well-formed CBOR map.
func oneCBORMap(b []byte) bool {
	var m map[any]any
	rest, err := cbor.UnmarshalFirst(b, &m)
	return err == nil && len(rest) == 0
}

// limitsDecoder has the depth and size limits the COSE key is read under,
// and nothing else of the verifier's options.
var limitsDecoder = func() cbor.DecMode {
	m, err := cbor.DecOptions{MaxNestedLevels: 4, MaxMapPairs: 16}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// withinCOSELimits reports whether b starts with a CBOR map (major type 5,
// not null or undefined) nested at most four deep with at most sixteen pairs
// in any map.
func withinCOSELimits(b []byte) bool {
	var m map[any]any
	_, err := limitsDecoder.UnmarshalFirst(b, &m)
	return len(b) > 0 && b[0]>>5 == 5 && err == nil
}

// otherwiseAcceptable holds when the parts of c the gateway reads are as an
// accepted ceremony requires, by the fuzz targets' own tests: the client
// data, the head of the authenticator data, and the key and what follows it
// (at registration) or the signature and counter (at sign-in).
func otherwiseAcceptable(c corpusCase) bool {
	ad := c.AuthenticatorData
	if !authDataAcceptable(ad) {
		return false
	}
	if c.Kind == "register" {
		return clientDataAcceptable(c.ClientDataJSON, "webauthn.create", c.Challenge) && ad[32]&0x40 != 0 &&
			c.PublicKeyAlg == passkey.AlgES256 && coseMatchesSPKI(ad, c.PublicKey) &&
			len(ad) >= 55 && bytes.Equal(ad[55:55+min(len(ad)-55, int(binary.BigEndian.Uint16(ad[53:55])))], c.CredentialID)
	}
	if !clientDataAcceptable(c.ClientDataJSON, "webauthn.get", c.Challenge) {
		return false
	}
	k, err := x509.ParsePKIXPublicKey(c.StoredKey)
	pub, ok := k.(*ecdsa.PublicKey)
	if err != nil || !ok {
		return false
	}
	h := sha256.Sum256(c.ClientDataJSON)
	digest := sha256.Sum256(append(bytes.Clone(ad), h[:]...))
	n := binary.BigEndian.Uint32(ad[33:37])
	return ecdsa.VerifyASN1(pub, digest[:], c.Signature) && (n == 0 && c.StoredCount == 0 || n > c.StoredCount)
}

// compare runs both verifiers on c. It returns "" when they agree, the name
// of the listed reason when they disagree for one, or a description of an
// unexplained disagreement.
func compare(c corpusCase) (reason string, unexplained error) {
	errOurs, errTheirs := ours(c), theirs(c)
	if (errOurs == nil) == (errTheirs == nil) {
		return "", nil
	}
	weAccept := errOurs == nil
	for _, d := range byDesign {
		if d.weAccept == weAccept && d.applies(c) {
			return d.name, nil
		}
	}
	return "", fmt.Errorf("%s (%s): ours %v; go-webauthn %v", c.Name, c.Kind, errOurs, errTheirs)
}

// TestDifferentialAgainstGoWebAuthn runs both verifiers on the corpus and on
// mutations of every field, and requires agreement except for the reasons in
// byDesign, each of which must be exercised.
func TestDifferentialAgainstGoWebAuthn(t *testing.T) {
	b, err := os.ReadFile(corpusFile)
	if err != nil {
		t.Fatal(err)
	}
	var cases []corpusCase
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	cases = append(cases, mutations()...)
	hit := map[string]int{}
	agreed, accepted := 0, 0
	for _, c := range cases {
		reason, err := compare(c)
		if err != nil {
			t.Error(err)
			continue
		}
		if reason != "" {
			hit[reason]++
			continue
		}
		agreed++
		if ours(c) == nil {
			accepted++
		}
	}
	for _, d := range byDesign {
		if hit[d.name] == 0 {
			t.Errorf("by-design disagreement %q is not exercised by any case", d.name)
		}
	}
	for _, d := range byDesign {
		t.Logf("by design, %d cases: %s. %s", hit[d.name], d.name, d.why)
	}
	t.Logf("%d cases; %d agreed (%d accepted by both)", len(cases), agreed, accepted)
	if accepted < 10 {
		t.Errorf("only %d cases accepted by both: the mutations no longer start from genuine ceremonies", accepted)
	}
}

// mutations makes, from one genuine registration and one genuine sign-in,
// a case for each change to each field. Sign-in mutations are signed again
// by the authenticator's key where the change is to signed data, so that each
// reaches the check it is aimed at rather than failing on the signature.
func mutations() []corpusCase {
	var out []corpusCase
	ch := challenge()
	a := passkeytest.New()
	counting := passkeytest.NewComputer()
	baseReg := func(au *passkeytest.Authenticator) corpusCase {
		r := au.Register(rp.ID, rp.Origin, ch, refHandle)
		return corpusCase{Kind: "register", Challenge: ch, CredentialID: r.CredentialID, ClientDataJSON: r.ClientDataJSON,
			AuthenticatorData: r.AuthenticatorData, PublicKey: r.PublicKey, PublicKeyAlg: r.PublicKeyAlg}
	}
	reg := func(name string, edit func(c *corpusCase)) {
		c := baseReg(a)
		c.AuthenticatorData = bytes.Clone(c.AuthenticatorData)
		edit(&c)
		c.Name = "mutated register: " + name
		out = append(out, c)
	}
	// signIn signs ad and cd with a, then lets edit change anything,
	// including the signature.
	signIn := func(name string, au *passkeytest.Authenticator, stored uint32, ad, cd []byte, edit func(c *corpusCase)) {
		as := au.SignWith(ad, cd)
		c := corpusCase{Name: "mutated sign-in: " + name, Kind: "sign-in", Challenge: ch, ClientDataJSON: as.ClientDataJSON,
			AuthenticatorData: as.AuthenticatorData, Signature: as.Signature, StoredKey: au.SPKI(), StoredCount: stored}
		if edit != nil {
			edit(&c)
		}
		out = append(out, c)
	}
	getCD := passkeytest.ClientData("webauthn.get", ch, rp.Origin)
	createCD := passkeytest.ClientData("webauthn.create", ch, rp.Origin)

	// Client data, the same mutations for both ceremonies.
	for _, m := range clientDataMutations(ch) {
		reg("client data: "+m.name, func(c *corpusCase) { c.ClientDataJSON = m.make("webauthn.create") })
		signIn("client data: "+m.name, a, 0, a.Head(rp.ID, 0x05), m.make("webauthn.get"), nil)
	}

	// Flags: every value of the flags byte. A registration's flags keep the
	// attested-data bit as written unless the value clears it.
	for f := 0; f < 256; f++ {
		reg(fmt.Sprintf("flags %08b", f), func(c *corpusCase) { c.AuthenticatorData[32] = byte(f) })
		ad := a.Head(rp.ID, byte(f))
		if f&0x40 != 0 {
			// A sign-in claiming attested data carries none.
			signIn(fmt.Sprintf("flags %08b", f), a, 0, ad, getCD, nil)
		} else if f&0x80 != 0 {
			signIn(fmt.Sprintf("flags %08b with an empty extension map", f), a, 0, append(ad, 0xa0), getCD, nil)
			signIn(fmt.Sprintf("flags %08b with no extension data", f), a, 0, ad, getCD, nil)
		} else {
			signIn(fmt.Sprintf("flags %08b", f), a, 0, ad, getCD, nil)
		}
	}

	// The relying-party ID hash: each byte changed, and other hosts.
	for i := 0; i < 32; i++ {
		reg(fmt.Sprintf("rpIdHash byte %d", i), func(c *corpusCase) { c.AuthenticatorData[i] ^= 0x01 })
		ad := a.Head(rp.ID, 0x05)
		ad[i] ^= 0x80
		signIn(fmt.Sprintf("rpIdHash byte %d", i), a, 0, ad, getCD, nil)
	}
	for _, host := range []string{"example.org", "AUTH.EXAMPLE.ORG", "auth.example.org.", "app.example.org", "", "https://auth.example.org"} {
		reg("relying party "+host, func(c *corpusCase) {
			h := sha256.Sum256([]byte(host))
			copy(c.AuthenticatorData, h[:])
		})
		signIn("relying party "+host, a, 0, a.Head(host, 0x05), getCD, nil)
	}

	// The counter, against stored counters either side.
	for _, tc := range []struct{ now, stored uint32 }{
		{0, 0}, {1, 0}, {0, 1}, {5, 5}, {6, 5}, {4, 5}, {0xffffffff, 0xfffffffe}, {0, 0xffffffff}, {0xffffffff, 0xffffffff},
	} {
		counting.Counter = tc.now
		signIn(fmt.Sprintf("counter %d against stored %d", tc.now, tc.stored), counting, tc.stored, counting.Head(rp.ID, 0x05), getCD, nil)
		reg(fmt.Sprintf("counter %d", tc.now), func(c *corpusCase) { binary.BigEndian.PutUint32(c.AuthenticatorData[33:37], tc.now) })
	}

	// The signature.
	good := a.SignWith(a.Head(rp.ID, 0x05), getCD)
	r, s := splitSig(good.Signature)
	n := elliptic.P256().Params().N
	sigs := map[string][]byte{
		"genuine":                  good.Signature,
		"high S":                   derSig(r.Bytes(), new(big.Int).Sub(n, s).Bytes()),
		"r plus n":                 derSig(new(big.Int).Add(r, n).Bytes(), s.Bytes()),
		"s zero":                   derSig(r.Bytes(), []byte{0}),
		"s equal to n":             derSig(r.Bytes(), n.Bytes()),
		"negative r":               append([]byte{0x30, byte(4 + len(r.Bytes()) + len(s.Bytes()) + 1)}, append(append([]byte{0x02, byte(len(r.Bytes()))}, r.Bytes()...), append([]byte{0x02, byte(len(s.Bytes()) + 1), 0}, s.Bytes()...)...)...),
		"long-form length":         append([]byte{0x30, 0x81}, good.Signature[1:]...),
		"wrapped in another SEQ":   append([]byte{0x30, byte(len(good.Signature))}, good.Signature...),
		"truncated by one":         good.Signature[:len(good.Signature)-1],
		"raw r and s":              append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...),
		"an empty sequence":        {0x30, 0x00},
		"needless leading zero":    derSig(append([]byte{0}, r.Bytes()...), s.Bytes()),
		"three integers":           append(append([]byte{0x30, byte(len(good.Signature))}, good.Signature[2:]...), 0x02, 0x01, 0x01),
		"swapped r and s":          derSig(s.Bytes(), r.Bytes()),
		"another key's":            passkeytest.New().SignWith(a.Head(rp.ID, 0x05), getCD).Signature,
		"over another challenge":   a.SignWith(a.Head(rp.ID, 0x05), passkeytest.ClientData("webauthn.get", challenge(), rp.Origin)).Signature,
		"trailing zero byte":       append(bytes.Clone(good.Signature), 0),
		"BER indefinite length":    append(append([]byte{0x30, 0x80}, good.Signature[2:]...), 0, 0),
		"integer with zero length": {0x30, 0x04, 0x02, 0x00, 0x02, 0x00},
	}
	for name, sig := range sigs {
		signIn("signature "+name, a, 0, a.Head(rp.ID, 0x05), getCD, func(c *corpusCase) { c.Signature = sig })
	}
	for i := 0; i < len(good.Signature); i += 7 {
		signIn(fmt.Sprintf("signature byte %d flipped", i), a, 0, a.Head(rp.ID, 0x05), getCD, func(c *corpusCase) {
			c.Signature = bytes.Clone(good.Signature)
			c.Signature[i] ^= 0x01
		})
	}

	// The stored key.
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384SPKI, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	for name, key := range map[string][]byte{
		"another P-256 key": passkeytest.New().SPKI(), "P-384": p384SPKI, "empty": nil, "truncated": a.SPKI()[:40],
	} {
		signIn("stored key "+name, a, 0, a.Head(rp.ID, 0x05), getCD, func(c *corpusCase) { c.StoredKey = key })
	}

	// Signed data that is not the ceremony's: trailing bytes after the head.
	signIn("trailing bytes after the head", a, 0, append(a.Head(rp.ID, 0x05), 0x00), getCD, nil)
	signIn("an empty extension map without the flag", a, 0, append(a.Head(rp.ID, 0x05), 0xa0), getCD, nil)
	signIn("extension data that is not a map", a, 0, append(a.Head(rp.ID, 0x85), 0x01), getCD, nil)
	signIn("extension data that is not CBOR", a, 0, append(a.Head(rp.ID, 0x85), 0xff), getCD, nil)
	signIn("extension data that is two maps", a, 0, append(a.Head(rp.ID, 0x85), 0xa0, 0xa0), getCD, nil)
	signIn("extension data that is a map then a byte", a, 0, append(a.Head(rp.ID, 0x85), 0xa0, 0x00), getCD, nil)
	signIn("extension data that is credProtect", a, 0, append(a.Head(rp.ID, 0x85), credProtectExt...), getCD, nil)
	signIn("extension data that is credProtect, flag clear", a, 0, append(a.Head(rp.ID, 0x05), credProtectExt...), getCD, nil)
	signIn("extension data that is null", a, 0, append(a.Head(rp.ID, 0x85), 0xf6), getCD, nil)
	signIn("extension data nested five deep", a, 0, append(a.Head(rp.ID, 0x85), nestedExt(5)...), getCD, nil)
	signIn("extension data nested four deep", a, 0, append(a.Head(rp.ID, 0x85), nestedExt(4)...), getCD, nil)
	signIn("extension data with seventeen extensions", a, 0, append(a.Head(rp.ID, 0x85), manyExt(17)...), getCD, nil)
	signIn("extension data with an extension named twice", a, 0, append(a.Head(rp.ID, 0x85), 0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02), getCD, nil)
	signIn("a registration's client data", a, 0, a.Head(rp.ID, 0x05), createCD, nil)

	// The registration's attested credential data and COSE key.
	cose := a.COSEKey()
	coseAt := 55 + len(a.ID)
	withKey := func(name string, key []byte, flags byte) {
		reg("COSE "+name, func(c *corpusCase) {
			c.AuthenticatorData = append(c.AuthenticatorData[:coseAt:coseAt], key...)
			c.AuthenticatorData[32] |= flags
		})
	}
	for i := 0; i < len(cose); i += 3 {
		k := bytes.Clone(cose)
		k[i] ^= 0x01
		withKey(fmt.Sprintf("byte %d flipped", i), k, 0)
	}
	x, y := cose[10:42], cose[45:77]
	generic := func(m map[int64]any) []byte { b, _ := cbor.Marshal(m); return b }
	withKey("map in another order", append([]byte{0xa5, 0x03, 0x26, 0x01, 0x02}, cose[5:]...), 0)
	withKey("encoded by a generic CBOR library", generic(map[int64]any{1: 2, 3: -7, -1: 1, -2: x, -3: y}), 0)
	withKey("with a key ID", generic(map[int64]any{1: 2, 2: []byte("kid"), 3: -7, -1: 1, -2: x, -3: y}), 0)
	withKey("without alg", generic(map[int64]any{1: 2, -1: 1, -2: x, -3: y}), 0)
	withKey("without crv", generic(map[int64]any{1: 2, 3: -7, -2: x, -3: y}), 0)
	withKey("with alg ES384", generic(map[int64]any{1: 2, 3: -35, -1: 1, -2: x, -3: y}), 0)
	withKey("with crv P-384", generic(map[int64]any{1: 2, 3: -7, -1: 2, -2: x, -3: y}), 0)
	withKey("with kty as text", generic(map[int64]any{1: "EC2", 3: -7, -1: 1, -2: x, -3: y}), 0)
	withKey("with a compressed point", generic(map[int64]any{1: 2, 3: -7, -1: 1, -2: x, -3: true}), 0)
	withKey("with x zero-padded to 33 bytes", generic(map[int64]any{1: 2, 3: -7, -1: 1, -2: append([]byte{0}, x...), -3: y}), 0)
	withKey("as a CBOR array", func() []byte { b, _ := cbor.Marshal([]any{2, -7, 1, x, y}); return b }(), 0)
	withKey("with text labels", func() []byte {
		b, _ := cbor.Marshal(map[string]any{"1": 2, "3": -7, "-1": 1, "-2": x, "-3": y})
		return b
	}(), 0)
	withKey("as an indefinite-length map", append(append([]byte{0xbf}, cose[1:]...), 0xff), 0)
	withKey("with a tag around it", append([]byte{0xd8, 0x18}, cose...), 0)
	withKey("with x as an indefinite-length byte string", append(append(append(append([]byte(nil), cose[:8]...), 0x5f, 0x58, 0x20), x...), append([]byte{0xff}, cose[42:]...)...), 0)
	withKey("followed by an extension map, flag set", append(bytes.Clone(cose), 0xa0), 0x80)
	withKey("followed by an extension map, flag clear", append(bytes.Clone(cose), 0xa0), 0)
	withKey("followed by a byte that is not CBOR, flag set", append(bytes.Clone(cose), 0xff), 0x80)
	withKey("with the extensions flag and nothing after", bytes.Clone(cose), 0x80)
	withKey("followed by two extension maps, flag set", append(bytes.Clone(cose), 0xa0, 0xa0), 0x80)
	withKey("followed by credProtect, flag set", append(bytes.Clone(cose), credProtectExt...), 0x80)
	withKey("followed by null, flag set", append(bytes.Clone(cose), 0xf6), 0x80)
	withKey("followed by extensions nested five deep, flag set", append(bytes.Clone(cose), nestedExt(5)...), 0x80)
	withKey("followed by seventeen extensions, flag set", append(bytes.Clone(cose), manyExt(17)...), 0x80)
	withKey("empty", nil, 0)
	for _, cut := range []int{1, 10, 40, 76} {
		withKey(fmt.Sprintf("cut to %d bytes", cut), cose[:cut], 0)
	}
	offCurve := bytes.Clone(cose)
	offCurve[76] ^= 0x01
	reg("COSE key off the curve, reported key the same", func(c *corpusCase) {
		c.AuthenticatorData = append(c.AuthenticatorData[:coseAt:coseAt], offCurve...)
	})

	// The attested credential data around the key.
	reg("AAGUID changed", func(c *corpusCase) { c.AuthenticatorData[40] ^= 0xff })
	reg("credential ID length one more", func(c *corpusCase) { c.AuthenticatorData[54]++ })
	reg("credential ID length one less", func(c *corpusCase) { c.AuthenticatorData[54]-- })
	reg("credential ID posted differs", func(c *corpusCase) { c.CredentialID = append(bytes.Clone(c.CredentialID), 0) })
	reg("credential ID posted is empty", func(c *corpusCase) { c.CredentialID = nil })
	reg("authenticator data cut to the head", func(c *corpusCase) { c.AuthenticatorData = c.AuthenticatorData[:37] })
	reg("authenticator data cut before the credential ID", func(c *corpusCase) { c.AuthenticatorData = c.AuthenticatorData[:55] })

	// What the browser reports alongside, which go-webauthn does not read.
	other := passkeytest.New()
	reg("reported key another's", func(c *corpusCase) { c.PublicKey = other.SPKI() })
	reg("reported key empty", func(c *corpusCase) { c.PublicKey = nil })
	reg("reported algorithm RS256", func(c *corpusCase) { c.PublicKeyAlg = -257 })
	reg("reported algorithm absent", func(c *corpusCase) { c.PublicKeyAlg = 0 })
	reg("challenge issued is empty", func(c *corpusCase) { c.Challenge = nil })
	emptyCD := func(typ string) []byte {
		return []byte(`{"type":"` + typ + `","challenge":"","origin":"` + rp.Origin + `"}`)
	}
	reg("challenge issued is empty, and the client data's too", func(c *corpusCase) {
		c.Challenge, c.ClientDataJSON = nil, emptyCD("webauthn.create")
	})
	signIn("challenge issued is empty, and the client data's too", a, 0, a.Head(rp.ID, 0x05), emptyCD("webauthn.get"),
		func(c *corpusCase) { c.Challenge = nil })
	return out
}

// credProtectExt is {"credProtect": 2}, an extension output an authenticator
// writes at registration.
var credProtectExt = append(append([]byte{0xa1, 0x6b}, "credProtect"...), 0x02)

// nestedExt is depth maps, each the only value of the one before.
func nestedExt(depth int) []byte {
	var b []byte
	for range depth {
		b = append(b, 0xa1, 0x61, 'a')
	}
	return append(b, 0x01)
}

// manyExt is a map of n extensions, each named by one letter.
func manyExt(n int) []byte {
	if n > 23 {
		panic("manyExt: a longer map needs a longer header")
	}
	b := []byte{0xa0 + byte(n)}
	for i := range n {
		b = append(b, 0x61, byte('a'+i), 0x01)
	}
	return b
}

type cdMutation struct {
	name string
	make func(typ string) []byte
}

// clientDataMutations are changes to clientDataJSON, for either ceremony.
func clientDataMutations(ch []byte) []cdMutation {
	c := enc(ch)
	raw := func(name, tmpl string) cdMutation {
		return cdMutation{name, func(typ string) []byte {
			return []byte(strings.NewReplacer("TYPE", typ, "CH", c, "ORIGIN", rp.Origin).Replace(tmpl))
		}}
	}
	return []cdMutation{
		raw("genuine", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","crossOrigin":false}`),
		raw("members in another order", `{"origin":"ORIGIN","crossOrigin":false,"challenge":"CH","type":"TYPE"}`),
		raw("an unknown member", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","extra":{"a":[1,2]}}`),
		raw("whitespace", " {\n \"type\" : \"TYPE\" ,\t\"challenge\":\"CH\",\"origin\":\"ORIGIN\"}\n"),
		raw("escaped slashes", `{"type":"TYPE","challenge":"CH","origin":"https:\/\/auth.example.org"}`),
		{"unicode escapes in type", func(typ string) []byte {
			return []byte(`{"type":"\u0077` + typ[1:] + `","challenge":"` + c + `","origin":"` + rp.Origin + `"}`)
		}},
		raw("type wrong", `{"type":"webauthn.other","challenge":"CH","origin":"ORIGIN"}`),
		raw("type absent", `{"challenge":"CH","origin":"ORIGIN"}`),
		raw("type a number", `{"type":1,"challenge":"CH","origin":"ORIGIN"}`),
		{"type in capitals", func(typ string) []byte {
			return []byte(`{"type":"` + strings.ToUpper(typ) + `","challenge":"` + c + `","origin":"` + rp.Origin + `"}`)
		}},
		{"member names in capitals", func(typ string) []byte {
			return []byte(`{"Type":"` + typ + `","CHALLENGE":"` + c + `","Origin":"` + rp.Origin + `"}`)
		}},
		raw("type given twice, the second wrong", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","type":"webauthn.other"}`),
		raw("type given twice, the second right", `{"type":"webauthn.other","challenge":"CH","origin":"ORIGIN","type":"TYPE"}`),
		raw("challenge another", `{"type":"TYPE","challenge":"`+enc(challenge())+`","origin":"ORIGIN"}`),
		raw("challenge padded", `{"type":"TYPE","challenge":"CH=","origin":"ORIGIN"}`),
		raw("challenge in standard base64", `{"type":"TYPE","challenge":"`+base64.StdEncoding.EncodeToString(ch)+`","origin":"ORIGIN"}`),
		raw("challenge absent", `{"type":"TYPE","origin":"ORIGIN"}`),
		raw("challenge empty", `{"type":"TYPE","challenge":"","origin":"ORIGIN"}`),
		raw("challenge with a trailing space", `{"type":"TYPE","challenge":"CH ","origin":"ORIGIN"}`),
		raw("challenge a number", `{"type":"TYPE","challenge":7,"origin":"ORIGIN"}`),
		raw("origin of a sibling app", `{"type":"TYPE","challenge":"CH","origin":"https://app.example.org"}`),
		raw("origin with a trailing slash", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN/"}`),
		raw("origin with a path", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN/sign-in"}`),
		raw("origin with the default port", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN:443"}`),
		raw("origin with another port", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN:8443"}`),
		raw("origin in capitals", `{"type":"TYPE","challenge":"CH","origin":"HTTPS://AUTH.EXAMPLE.ORG"}`),
		raw("origin over http", `{"type":"TYPE","challenge":"CH","origin":"http://auth.example.org"}`),
		raw("origin with user info", `{"type":"TYPE","challenge":"CH","origin":"https://me@auth.example.org"}`),
		raw("origin with a trailing dot", `{"type":"TYPE","challenge":"CH","origin":"https://auth.example.org."}`),
		raw("origin absent", `{"type":"TYPE","challenge":"CH"}`),
		raw("origin null", `{"type":"TYPE","challenge":"CH","origin":null}`),
		raw("crossOrigin true", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","crossOrigin":true}`),
		raw("crossOrigin null", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","crossOrigin":null}`),
		raw("crossOrigin a string", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","crossOrigin":"false"}`),
		raw("topOrigin this origin", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","topOrigin":"ORIGIN"}`),
		raw("topOrigin this origin, cross-origin", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","crossOrigin":true,"topOrigin":"ORIGIN"}`),
		raw("topOrigin empty", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","topOrigin":""}`),
		raw("topOrigin null", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","topOrigin":null}`),
		raw("tokenBinding present", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","tokenBinding":{"status":"present","id":"x"}}`),
		raw("tokenBinding without status", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN","tokenBinding":{}}`),
		raw("not an object", `["TYPE","CH","ORIGIN"]`),
		raw("trailing garbage", `{"type":"TYPE","challenge":"CH","origin":"ORIGIN"}x`),
		raw("empty", ``),
	}
}

// serverChallenge stands for the challenge the gateway issued, which is 32
// random bytes and never the attacker's choice. The seeds carry the
// challenge their client data was made for; a fuzzed one shorter than
// go-webauthn's minimum of 16 bytes is replaced, since go-webauthn refuses a
// session with one before it reads the response.
func serverChallenge(ch []byte) []byte {
	if len(ch) < 16 {
		return fuzzChallenge
	}
	return ch
}

// allCases is the corpus and the mutations, the fuzz targets' seeds.
func allCases(f *testing.F) []corpusCase {
	var cases []corpusCase
	seeds(f, func(c corpusCase) { cases = append(cases, c) })
	return append(cases, mutations()...)
}

// A sign-in with arbitrary client data, authenticator data and stored
// counter, signed by the registered key (or, when sign is false, carrying an
// arbitrary signature): both verifiers must agree, but for the reasons listed.
func FuzzDifferentialSignIn(f *testing.F) {
	a := passkeytest.New()
	for _, c := range allCases(f) {
		if c.Kind == "sign-in" {
			f.Add(c.Challenge, c.ClientDataJSON, c.AuthenticatorData, c.StoredCount, true, c.Signature)
		}
	}
	key := a.SPKI()
	f.Fuzz(func(t *testing.T, ch, cd, ad []byte, stored uint32, sign bool, sig []byte) {
		ch = serverChallenge(ch)
		if sign {
			sig = a.SignWith(ad, cd).Signature
		}
		c := corpusCase{Name: "fuzzed sign-in", Kind: "sign-in", Challenge: ch, ClientDataJSON: cd,
			AuthenticatorData: ad, Signature: sig, StoredKey: key, StoredCount: stored}
		if _, err := compare(c); err != nil {
			t.Fatalf("%v\nclient data %q\nauthenticator data %x\nstored count %d signature %x", err, cd, ad, stored, sig)
		}
	})
}

// A registration with every field arbitrary: both verifiers must agree, but
// for the reasons listed.
func FuzzDifferentialRegistration(f *testing.F) {
	for _, c := range allCases(f) {
		if c.Kind == "register" {
			f.Add(c.Challenge, c.CredentialID, c.ClientDataJSON, c.AuthenticatorData, c.PublicKey, c.PublicKeyAlg)
		}
	}
	f.Fuzz(func(t *testing.T, ch, id, cd, ad, spki []byte, alg int) {
		ch = serverChallenge(ch)
		c := corpusCase{Name: "fuzzed registration", Kind: "register", Challenge: ch, CredentialID: id,
			ClientDataJSON: cd, AuthenticatorData: ad, PublicKey: spki, PublicKeyAlg: alg}
		if _, err := compare(c); err != nil {
			t.Fatalf("%v\nid %x\nclient data %q\nauthenticator data %x\nkey %x alg %d", err, id, cd, ad, spki, alg)
		}
	})
}
