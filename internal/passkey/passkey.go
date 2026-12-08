// Package passkey verifies WebAuthn passkey registrations and sign-ins for the
// one shape this gateway accepts: a discoverable ES256 (P-256) credential held
// by the device's own passkey provider (a phone's, or a computer's Touch ID or
// Windows Hello), with user verification, and no attestation. Nothing else is
// supported, on purpose.
//
// A general WebAuthn library (go-webauthn) was tried and set aside: it links
// attestation formats, TPM and certificate-chain parsing, JWT and a metadata
// service client, ten modules and about 65,000 lines, none of which is used
// when attestation is "none". The one part of a ceremony that needs a real
// parser, the CBOR of the credential's COSE key, is read with
// fxamacker/cbor, a fuzzed and widely used CBOR library with no dependency
// beyond a float16 package. The rest is fixed-layout bytes and a little JSON,
// small enough to read in one sitting:
//
//   - clientDataJSON: the ceremony type, the challenge this server issued, and
//     the exact origin of the sign-in host.
//   - authenticatorData: the hash of the relying-party ID (the sign-in host),
//     the user-present and user-verified flags, and the signature counter.
//   - at registration, the COSE key in authenticatorData (decoded with
//     fxamacker/cbor) must be an ES256 key on P-256 in CTAP2's canonical
//     encoding, and the same key the browser reports (SubjectPublicKeyInfo,
//     from getPublicKey()), which is the form stored.
//   - at sign-in, an ECDSA signature (Go's crypto/ecdsa) over
//     authenticatorData followed by the SHA-256 of clientDataJSON.
//   - in both ceremonies, nothing after the head (sign-in) or the COSE key
//     (registration) unless the extensions flag is set, and then exactly one
//     CBOR map, whose contents are not read.
//
// Each passkey's COSE algorithm is stored with it, and the checks dispatch on
// that algorithm under an explicit policy (allowedAlgs), which lists ES256
// alone. A passkey whose algorithm leaves the policy is refused at sign-in,
// so an algorithm can be withdrawn, or another added beside it, without
// assuming what a stored passkey uses.
//
// The tests hold the verifier to its recorded behaviour: a corpus of
// real-shaped and mutated ceremonies with their verdicts
// (testdata/corpus.json), fuzz targets for every field a browser posts, a
// passkey stored in the gateway's format as fixed bytes, and a differential
// test and fuzz targets that run go-webauthn beside the verifier and allow
// only the disagreements listed there, each with its reason. go-webauthn is
// imported by those tests alone. The WebAuthn Level 3 test vectors
// (testdata/w3c-vectors.json), the one set of ceremonies this repository did
// not make, each give a listed verdict.
//
// Registration carries no attestation, so nothing at registration is signed:
// the flags (user verified, backed up), the provider ID and the key are what
// the posting browser says they are. A script holding a software key can
// therefore register one. That is the normal choice for consumer passkeys,
// and it means registration is only as strong as the session that asks for
// it: the server decides who may add a passkey (see the server package). At
// sign-in the flags are signed by the registered key, so they are as
// trustworthy as that key.
package passkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

// AlgES256 is the COSE algorithm identifier for ECDSA with P-256 and SHA-256,
// the only algorithm implemented. Apple and Google passkeys both use it.
const AlgES256 = -7

// allowedAlgs is the algorithm policy: the COSE algorithms a passkey may be
// registered with and may sign in with. Each passkey's algorithm is stored
// with it, and a stored passkey whose algorithm is not listed here is refused
// at sign-in, so withdrawing an algorithm is a change to this line alone.
// Adding one also needs its key check in matchKey and its signature check in
// verifySignature; an algorithm listed here without them is still refused.
// Registration offers only ES256 (pubKeyCredParams in passkey.js).
var allowedAlgs = []int{AlgES256}

// Allowed reports whether the algorithm policy accepts the COSE algorithm alg.
func Allowed(alg int) bool {
	return slices.Contains(allowedAlgs, alg)
}

// Authenticator-data flag bits (WebAuthn §6.1).
const (
	flagUP = 1 << 0 // user present
	flagUV = 1 << 2 // user verified (face, fingerprint or PIN)
	flagBE = 1 << 3 // backup eligible (a synced passkey)
	flagBS = 1 << 4 // backed up
	flagAT = 1 << 6 // attested credential data included
	flagED = 1 << 7 // extension data included
)

// maxCredentialID is WebAuthn's limit on a credential ID's length.
const maxCredentialID = 1023

// Errors. They are deliberately coarse: the caller shows one message for any
// failure and records which check failed in the audit log.
var (
	ErrClientData  = errors.New("passkey: client data does not match this sign-in")
	ErrAuthData    = errors.New("passkey: authenticator data does not match this sign-in")
	ErrNotVerified = errors.New("passkey: the authenticator did not verify the person")
	ErrKey         = errors.New("passkey: unsupported or mismatched public key")
	ErrSignature   = errors.New("passkey: signature does not verify")
	ErrCounter     = errors.New("passkey: signature counter went backwards")
	// ErrAlgorithm is a refusal by the algorithm policy (allowedAlgs). It is
	// an ErrKey, so a caller that shows one message needs no change, and a
	// caller can tell it apart for its own log.
	ErrAlgorithm = fmt.Errorf("%w: the algorithm is outside the policy", ErrKey)

	// errTrailing and errExtensions are ErrAuthData, told apart in the
	// operator log: bytes after the head or the key with the extensions flag
	// clear, and extension data that is not exactly one CBOR map. A real
	// authenticator refused by either would show here, not as a refusal for
	// another host.
	errTrailing   = fmt.Errorf("%w: bytes after the authenticator data without the extensions flag", ErrAuthData)
	errExtensions = fmt.Errorf("%w: extension data is not exactly one CBOR map", ErrAuthData)
)

// RelyingParty is the sign-in host as WebAuthn sees it. ID is the host name
// alone (auth.example.org): passkeys are bound to that host, not to the whole
// domain, so no other application on the domain can ask the browser to use
// them. Origin is the exact scheme://host[:port] the pages are served from.
type RelyingParty struct {
	ID     string
	Origin string

	// uvNotRequired lifts the user-verified check. Only a test can set it
	// (export_test.go), to run the specification's test vectors, whose
	// flags are random, through the rest of the verifier.
	uvNotRequired bool
}

// Registration is what the browser returns from navigator.credentials.create,
// decoded from the posted form.
type Registration struct {
	CredentialID      []byte // rawId
	ClientDataJSON    []byte
	AuthenticatorData []byte // response.getAuthenticatorData()
	PublicKey         []byte // response.getPublicKey(): SubjectPublicKeyInfo DER
	PublicKeyAlg      int    // response.getPublicKeyAlgorithm()
	// Attachment and Transports are what the browser reports about where the
	// passkey was made: credential.authenticatorAttachment ("platform" or
	// "cross-platform") and response.getTransports() ("internal", "hybrid",
	// "usb" and so on). Nothing signs them, so they describe the choice the
	// person's own browser made; they steer an honest mistake, such as saving
	// to a phone over Bluetooth, and are no defence against a hostile script.
	Attachment string
	Transports []string
}

// HeldByThisDevice reports whether the browser says the passkey is held by
// the device the ceremony ran on: a platform authenticator, reached through
// the "internal" transport. A passkey made on a phone over Bluetooth or a QR
// code reports "cross-platform" and "hybrid", and a security key reports
// "cross-platform" and "usb", "nfc" or "ble"; neither is held by this device.
// A browser that reports no transports is not taken at its word.
func (r Registration) HeldByThisDevice() bool {
	if r.Attachment != "" && r.Attachment != "platform" {
		return false
	}
	for _, t := range r.Transports {
		if t == "internal" {
			return true
		}
	}
	return false
}

// Credential is a verified registration, ready to store.
type Credential struct {
	ID        []byte
	Alg       int    // the COSE algorithm, stored with the key and passed to VerifyAssertion
	PublicKey []byte // SubjectPublicKeyInfo DER, P-256 for ES256
	SignCount uint32
	AAGUID    [16]byte // the passkey provider's identifier; zero when withheld
	Synced    bool     // backup eligible: the passkey lives in a synced provider
}

// Assertion is what the browser returns from navigator.credentials.get.
type Assertion struct {
	CredentialID      []byte
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte // ASN.1 DER ECDSA signature
	UserHandle        []byte
}

// VerifyRegistration checks a new credential against the challenge this server
// issued for it.
func (rp RelyingParty) VerifyRegistration(reg Registration, challenge []byte) (Credential, error) {
	if err := rp.checkClientData(reg.ClientDataJSON, "webauthn.create", challenge); err != nil {
		return Credential{}, err
	}
	ad, err := rp.parseAuthData(reg.AuthenticatorData)
	if err != nil {
		return Credential{}, err
	}
	if ad.flags&flagAT == 0 {
		return Credential{}, ErrAuthData
	}
	rest := ad.rest
	if len(rest) < 18 {
		return Credential{}, ErrAuthData
	}
	var aaguid [16]byte
	copy(aaguid[:], rest[:16])
	idLen := int(binary.BigEndian.Uint16(rest[16:18]))
	rest = rest[18:]
	if idLen == 0 || idLen > maxCredentialID || len(rest) < idLen {
		return Credential{}, ErrAuthData
	}
	credID, coseKey := rest[:idLen], rest[idLen:]
	if !bytes.Equal(credID, reg.CredentialID) {
		return Credential{}, ErrAuthData
	}
	if !Allowed(reg.PublicKeyAlg) {
		return Credential{}, ErrAlgorithm
	}
	// The key must be the canonical encoding of the reported key, and its
	// own algorithm (COSE label 3) the reported algorithm, so the algorithm
	// stored is the one the key was checked under. The decoder's byte count
	// marks where the key ends; what follows must be the extensions, as the
	// flags announce them.
	alg, after, err := matchKey(reg.PublicKeyAlg, coseKey, reg.PublicKey)
	if err != nil || alg != reg.PublicKeyAlg {
		return Credential{}, ErrKey
	}
	if err := checkExtensions(ad.flags, after); err != nil {
		return Credential{}, err
	}
	return Credential{
		ID:        append([]byte(nil), credID...),
		Alg:       alg,
		PublicKey: append([]byte(nil), reg.PublicKey...),
		SignCount: ad.signCount,
		AAGUID:    aaguid,
		Synced:    ad.flags&flagBE != 0,
	}, nil
}

// VerifyAssertion checks a sign-in against the challenge this server issued
// and the stored public key with its stored COSE algorithm, and returns the
// authenticator's new signature counter. A passkey whose algorithm the policy
// no longer allows (allowedAlgs) is refused with ErrAlgorithm, an ErrKey,
// before anything else
// is read. storedCount is the counter saved at the last use. Synced passkeys
// always report zero; a counter that is non-zero and has not increased means
// the key may have been copied, and is refused.
func (rp RelyingParty) VerifyAssertion(a Assertion, challenge []byte, alg int, publicKey []byte, storedCount uint32) (uint32, error) {
	if !Allowed(alg) {
		return 0, ErrAlgorithm
	}
	if err := rp.checkClientData(a.ClientDataJSON, "webauthn.get", challenge); err != nil {
		return 0, err
	}
	ad, err := rp.parseAuthData(a.AuthenticatorData)
	if err != nil {
		return 0, err
	}
	// At sign-in only the extensions may follow the head.
	if err := checkExtensions(ad.flags, ad.rest); err != nil {
		return 0, err
	}
	cdHash := sha256.Sum256(a.ClientDataJSON)
	signed := make([]byte, 0, len(a.AuthenticatorData)+len(cdHash))
	signed = append(signed, a.AuthenticatorData...)
	signed = append(signed, cdHash[:]...)
	if err := verifySignature(alg, publicKey, signed, a.Signature); err != nil {
		return 0, err
	}
	if (ad.signCount != 0 || storedCount != 0) && ad.signCount <= storedCount {
		return 0, ErrCounter
	}
	return ad.signCount, nil
}

// clientData is the part of clientDataJSON this package reads. topOrigin is
// present only when the ceremony ran in a cross-origin iframe, which the
// sign-in pages forbid (frame-ancestors 'none'); its presence is refused.
type clientData struct {
	Type        string
	Challenge   string
	Origin      string
	CrossOrigin bool
	TopOrigin   *string
}

// checkClientData reads clientDataJSON as the browser writes it. Go's
// encoding/json matches member names without regard to case, so each member
// is read by its exact name from a map, and a member whose name differs from
// one of these only in case ("tYpe") is refused. The challenge must be the
// exact unpadded base64url of the one issued.
func (rp RelyingParty) checkClientData(raw []byte, typ string, challenge []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return ErrClientData
	}
	// A member named twice would be read last-wins, so an object that
	// names any member twice is refused: a browser never writes one.
	if duplicateMember(raw) {
		return ErrClientData
	}
	var cd clientData
	fields := map[string]any{
		"type": &cd.Type, "challenge": &cd.Challenge, "origin": &cd.Origin,
		"crossOrigin": &cd.CrossOrigin, "topOrigin": &cd.TopOrigin,
	}
	for got := range m {
		for name := range fields {
			if got != name && strings.EqualFold(got, name) {
				return ErrClientData
			}
		}
	}
	for name, v := range fields {
		if r, ok := m[name]; ok && json.Unmarshal(r, v) != nil {
			return ErrClientData
		}
	}
	if cd.Type != typ || cd.Origin != rp.Origin || cd.CrossOrigin || cd.TopOrigin != nil {
		return ErrClientData
	}
	want := base64.RawURLEncoding.EncodeToString(challenge)
	if len(challenge) == 0 || subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(want)) != 1 {
		return ErrClientData
	}
	return nil
}

type authData struct {
	flags     byte
	signCount uint32
	rest      []byte // attested credential data and extensions, when present
}

// parseAuthData reads the fixed 37-byte head of authenticatorData and checks
// the relying-party hash and the presence and verification flags, which every
// ceremony here requires.
func (rp RelyingParty) parseAuthData(b []byte) (authData, error) {
	if len(b) < 37 {
		return authData{}, ErrAuthData
	}
	want := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(b[:32], want[:]) != 1 {
		return authData{}, ErrAuthData
	}
	flags := b[32]
	if flags&flagUP == 0 || (flags&flagUV == 0 && !rp.uvNotRequired) {
		return authData{}, ErrNotVerified
	}
	// WebAuthn Level 3, sections 7.1 and 7.2: a credential that is not
	// backup eligible cannot be backed up, so BS without BE is malformed.
	if flags&flagBS != 0 && flags&flagBE == 0 {
		return authData{}, ErrAuthData
	}
	return authData{flags: flags, signCount: binary.BigEndian.Uint32(b[33:37]), rest: b[37:]}, nil
}

// checkExtensions checks what follows the head of the authenticator data at
// sign-in, or the COSE key at registration (WebAuthn §6.1). With the
// extensions flag clear nothing may follow. With it set, exactly one CBOR map
// keyed by extension identifiers must follow, read with the COSE key's strict
// options (no duplicate keys, indefinite lengths or tags, and bounded depth
// and size), and nothing after it. The extensions themselves are not read.
func checkExtensions(flags byte, b []byte) error {
	if flags&flagED == 0 {
		if len(b) != 0 {
			return errTrailing
		}
		return nil
	}
	// The major type is checked first, because CBOR null and undefined
	// decode into a map without error.
	if len(b) == 0 || b[0]>>5 != 5 {
		return errExtensions
	}
	var exts map[string]any
	rest, err := coseDecode.UnmarshalFirst(b, &exts)
	if err != nil || len(rest) != 0 {
		return errExtensions
	}
	return nil
}

// matchKey checks a registration's key for the algorithm alg: the COSE key at
// the start of coseKey must be the key the browser reports (spki), and must
// name alg as its own algorithm. It returns the COSE key's algorithm and what
// follows the key. An algorithm with no check here is refused.
func matchKey(alg int, coseKey, spki []byte) (coseAlg int, rest []byte, err error) {
	switch alg {
	case AlgES256:
		pub, err := parseP256(spki)
		if err != nil {
			return 0, nil, err
		}
		return matchCOSEKey(coseKey, alg, pub)
	}
	return 0, nil, ErrKey
}

// verifySignature checks sig over signed (authenticatorData followed by the
// SHA-256 of clientDataJSON) with the stored key, by the stored algorithm. An
// algorithm with no check here is refused.
func verifySignature(alg int, publicKey, signed, sig []byte) error {
	switch alg {
	case AlgES256:
		pub, err := parseP256(publicKey)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return ErrSignature
		}
		return nil
	}
	return ErrKey
}

func parseP256(spki []byte) (*ecdsa.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, ErrKey
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, ErrKey
	}
	return pub, nil
}

// coseEC2 is a COSE_Key for an elliptic-curve key (RFC 9053), with the
// labels as CBOR integers.
type coseEC2 struct {
	Kty int64  `cbor:"1,keyasint"`
	Alg int64  `cbor:"3,keyasint"`
	Crv int64  `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

// The COSE values of the one key accepted: EC2, ES256, P-256.
const (
	coseKtyEC2  = 2
	coseCrvP256 = 1
)

// coseDecode reads a COSE key strictly: no duplicate or unknown labels, no
// indefinite lengths and no tags. checkExtensions reads extension data with
// the same options. coseEncode writes the canonical CBOR that
// CTAP2 requires. matchCOSEKey applies both: the key must decode under these
// options, and must re-encode to exactly the bytes received. Either alone
// refuses each of those encodings; TestCOSEDecoderOptions pins the options,
// and the corpus the comparison, so neither can be dropped unnoticed.
var (
	coseDecode = mustDecMode(cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		MaxNestedLevels:   4,
		MaxMapPairs:       16,
	})
	coseEncode = mustEncMode(cbor.CTAP2EncOptions())
)

// matchCOSEKey decodes the COSE key at the start of b (fxamacker/cbor), and
// returns its algorithm and what follows it. The key must be an EC2 key on
// P-256 whose own algorithm (COSE label 3) is alg, written in
// CTAP2's canonical encoding, as Apple's and Google's passkeys write it, and
// must be pub: the key the browser reports as SubjectPublicKeyInfo. That
// binds the reported key to the key the authenticator wrote. With
// attestation "none" nothing signs either, so this is a consistency check on
// the person's own browser, not proof of which device holds the key.
func matchCOSEKey(b []byte, alg int, pub *ecdsa.PublicKey) (coseAlg int, rest []byte, err error) {
	var k coseEC2
	rest, err = coseDecode.UnmarshalFirst(b, &k)
	if err != nil {
		return 0, nil, ErrKey
	}
	if k.Kty != coseKtyEC2 || k.Alg != int64(alg) || k.Crv != coseCrvP256 {
		return 0, nil, ErrKey
	}
	canonical, err := coseEncode.Marshal(k)
	if err != nil || !bytes.Equal(canonical, b[:len(b)-len(rest)]) {
		return 0, nil, ErrKey
	}
	ecdh, err := pub.ECDH()
	if err != nil {
		return 0, nil, ErrKey
	}
	raw := ecdh.Bytes() // 0x04 || x || y
	if len(raw) != 65 || !bytes.Equal(k.X, raw[1:33]) || !bytes.Equal(k.Y, raw[33:65]) {
		return 0, nil, ErrKey
	}
	return int(k.Alg), rest, nil
}

func mustDecMode(o cbor.DecOptions) cbor.DecMode {
	m, err := o.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}

func mustEncMode(o cbor.EncOptions) cbor.EncMode {
	m, err := o.EncMode()
	if err != nil {
		panic(err)
	}
	return m
}

// AAGUIDString formats a provider identifier the usual way.
func AAGUIDString(a [16]byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", a[0:4], a[4:6], a[6:8], a[8:10], a[10:16])
}

// duplicateMember reports whether the top-level JSON object raw names any
// member more than once. raw has already been decoded as an object.
func duplicateMember(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return true
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return true
		}
		name, ok := t.(string)
		if !ok || seen[name] {
			return true
		}
		seen[name] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return true
		}
	}
	return false
}
