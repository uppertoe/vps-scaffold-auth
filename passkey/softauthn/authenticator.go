// Package softauthn is a software passkey authenticator for labs and tests.
// It produces exactly what a phone's or a computer's passkey provider returns
// to the browser, for the gateway's registration (/passkeys/register) and
// sign-in (/passkey/login), so a lab outside this module can add a passkey and
// sign in with it without a browser. Gateway drives both ceremonies over
// HTTP, and the softpasskey command (cmd/softpasskey) wraps it.
//
// The package is for testing only. Its keys are held in memory, or in a file
// in the clear (Credential), and it is never linked into the gateway binary.
package softauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

// AlgES256 is the COSE algorithm identifier for ECDSA with P-256 and
// SHA-256, the only one the gateway accepts.
const AlgES256 = -7

// Authenticator-data flags (WebAuthn §6.1).
const (
	FlagUP = 0x01 // user present
	FlagUV = 0x04 // user verified
	FlagBE = 0x08 // backup eligible
	FlagBS = 0x10 // backed up
	FlagAT = 0x40 // attested credential data included
)

// Authenticator holds one passkey.
type Authenticator struct {
	Key        *ecdsa.PrivateKey
	ID         []byte
	UserHandle []byte
	AAGUID     [16]byte
	Counter    uint32 // 0 models a synced passkey; set non-zero to model a counting one
	Flags      byte   // authenticator-data flags; New sets UP|UV|BE|BS
	// Attachment and Transports are what the browser reports at registration.
	// New models a phone's own provider ("platform"; "internal" and "hybrid");
	// set them to model a passkey saved to a phone over Bluetooth or a QR code
	// ("cross-platform"; "hybrid").
	Attachment string
	Transports []string
}

// WindowsHello is the identifier (AAGUID) Windows Hello reports.
var WindowsHello = [16]byte{0x08, 0x98, 0x70, 0x58, 0xca, 0xdc, 0x4b, 0x81, 0xb6, 0xe1, 0x30, 0xde, 0x50, 0xdc, 0xbe, 0x96}

// New makes an authenticator with a fresh P-256 key and credential ID, as a
// phone's synced passkey provider would.
func New() *Authenticator {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		panic(err)
	}
	return &Authenticator{Key: k, ID: id, Flags: FlagUP | FlagUV | FlagBE | FlagBS, Attachment: "platform", Transports: []string{"internal", "hybrid"}}
}

// NewComputer makes an authenticator that models a computer's own one, as
// Windows Hello reports itself: held by the computer ("platform";
// "internal"), not synced, and counting its signatures.
func NewComputer() *Authenticator {
	a := New()
	a.Flags = FlagUP | FlagUV
	a.Transports = []string{"internal"}
	a.AAGUID = WindowsHello
	a.Counter = 1
	return a
}

// ClientData builds clientDataJSON for a ceremony.
func ClientData(typ string, challenge []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]any{
		"type":        typ,
		"challenge":   base64.RawURLEncoding.EncodeToString(challenge),
		"origin":      origin,
		"crossOrigin": false,
	})
	return b
}

// Head is the start of authenticator data: the SHA-256 of rpID, the flags
// and the signature counter.
func (a *Authenticator) Head(rpID string, flags byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append([]byte(nil), h[:]...)
	out = append(out, flags)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], a.Counter)
	return append(out, c[:]...)
}

// COSEKey is the authenticator's public key as a CBOR COSE_Key map.
func (a *Authenticator) COSEKey() []byte {
	// The uncompressed point is 0x04, then X and Y, 32 bytes each.
	pt, err := a.Key.PublicKey.Bytes()
	if err != nil || len(pt) != 65 {
		panic("softauthn: the key is not a P-256 key")
	}
	x, y := pt[1:33], pt[33:65]
	out := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	out = append(out, x...)
	out = append(out, 0x22, 0x58, 0x20)
	return append(out, y...)
}

// SPKI is the public key as the browser's getPublicKey() reports it.
func (a *Authenticator) SPKI() []byte {
	b, err := x509.MarshalPKIXPublicKey(&a.Key.PublicKey)
	if err != nil {
		panic(err)
	}
	return b
}

// Registration is what navigator.credentials.create returns, in the parts
// the gateway reads.
type Registration struct {
	CredentialID      []byte // rawId
	ClientDataJSON    []byte
	AuthenticatorData []byte // response.getAuthenticatorData()
	PublicKey         []byte // response.getPublicKey(): SubjectPublicKeyInfo DER
	PublicKeyAlg      int    // response.getPublicKeyAlgorithm()
	Attachment        string // authenticatorAttachment
	Transports        []string
}

// Form is the registration as the gateway's page posts it to
// /passkeys/register: each binary value in unpadded base64url.
func (r Registration) Form() url.Values {
	enc := base64.RawURLEncoding.EncodeToString
	return url.Values{
		"id":                {enc(r.CredentialID)},
		"clientDataJSON":    {enc(r.ClientDataJSON)},
		"authenticatorData": {enc(r.AuthenticatorData)},
		"publicKey":         {enc(r.PublicKey)},
		"publicKeyAlg":      {strconv.Itoa(r.PublicKeyAlg)},
		"attachment":        {r.Attachment},
		"transports":        {strings.Join(r.Transports, ",")},
	}
}

// Assertion is what navigator.credentials.get returns, in the parts the
// gateway reads.
type Assertion struct {
	CredentialID      []byte
	ClientDataJSON    []byte
	AuthenticatorData []byte
	Signature         []byte // ASN.1 DER ECDSA signature
	UserHandle        []byte
	Attachment        string
}

// Form is the assertion as the gateway's sign-in page posts it to
// /passkey/login: each binary value in unpadded base64url.
func (s Assertion) Form() url.Values {
	enc := base64.RawURLEncoding.EncodeToString
	return url.Values{
		"id":                {enc(s.CredentialID)},
		"clientDataJSON":    {enc(s.ClientDataJSON)},
		"authenticatorData": {enc(s.AuthenticatorData)},
		"signature":         {enc(s.Signature)},
		"userHandle":        {enc(s.UserHandle)},
		"attachment":        {s.Attachment},
	}
}

// Register answers navigator.credentials.create for rpID and origin.
func (a *Authenticator) Register(rpID, origin string, challenge, userHandle []byte) Registration {
	a.UserHandle = userHandle
	ad := a.Head(rpID, a.Flags|FlagAT)
	ad = append(ad, a.AAGUID[:]...)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(a.ID)))
	ad = append(ad, l[:]...)
	ad = append(ad, a.ID...)
	ad = append(ad, a.COSEKey()...)
	return Registration{
		CredentialID:      a.ID,
		ClientDataJSON:    ClientData("webauthn.create", challenge, origin),
		AuthenticatorData: ad,
		PublicKey:         a.SPKI(),
		PublicKeyAlg:      AlgES256,
		Attachment:        a.Attachment,
		Transports:        append([]string(nil), a.Transports...),
	}
}

// SignIn answers navigator.credentials.get for rpID and origin. A counting
// authenticator advances its counter first, as a real one does.
func (a *Authenticator) SignIn(rpID, origin string, challenge []byte) Assertion {
	if a.Counter != 0 {
		a.Counter++
	}
	return a.SignWith(a.Head(rpID, a.Flags), ClientData("webauthn.get", challenge, origin))
}

// SignWith signs arbitrary authenticator data and client data, for tests that
// tamper with either.
func (a *Authenticator) SignWith(authData, clientData []byte) Assertion {
	h := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte(nil), authData...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.Key, digest[:])
	if err != nil {
		panic(err)
	}
	return Assertion{
		CredentialID:      a.ID,
		ClientDataJSON:    clientData,
		AuthenticatorData: authData,
		Signature:         sig,
		UserHandle:        a.UserHandle,
		Attachment:        a.Attachment,
	}
}
