// Package assertion mints the signed identity assertion that /verify returns
// in Remote-Assertion: a compact JWS, signed with Ed25519 (alg EdDSA), whose
// claims repeat the Remote-* headers of the same answer. An app that checks
// the signature, and that the claims equal the headers, no longer depends on
// the proxy alone to keep a forged identity out.
//
// It uses only the standard library: crypto/ed25519, encoding/json and
// base64url without padding. There is no JWT dependency, and nothing here
// parses a token: the gateway only mints.
//
// The key is an Ed25519 seed (AUTH_SIGNING_KEY). Its kid is the RFC 7638
// thumbprint of the public key as an OKP JWK, so the published key set
// (signing-keys.pub) names each key by a value anyone can recompute from it.
package assertion

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"
	"time"
)

// Lifetime is how long an assertion is valid: exp is iat plus this. A
// verifier allows its own leeway for clock skew.
const Lifetime = 60 * time.Second

// Alg is the only algorithm the gateway signs with, and the only one a
// verifier should accept.
const Alg = "EdDSA"

// b64 is base64url without padding, as JWS and JWK use.
var b64 = base64.RawURLEncoding

// header is the JWS protected header. Its fields are fixed per key: the
// gateway never signs with any other alg.
type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Claims are the assertion's claims. Sub, Roles and Reader are exactly the
// values of Remote-User, Remote-Roles and Remote-Reader in the same answer
// (Sub is empty for a request admitted by a network).
type Claims struct {
	Iss    string `json:"iss"`
	Aud    string `json:"aud"`
	Sub    string `json:"sub"`
	Roles  string `json:"roles"`
	Reader string `json:"reader"`
	Iat    int64  `json:"iat"`
	Exp    int64  `json:"exp"`
	Jti    string `json:"jti"`
	// Team is the team the session belongs to. It is left out of the
	// JSON when empty, never sent as "" or null, so a note from a session
	// with no team has no team key at all. The standard build has
	// no session with a team, so it never sends the claim. When
	// present it matches ValidTeam.
	Team string `json:"team,omitempty"`
	// Tenant is the same value as Team, under the claim's name before the
	// rename to team. It is deprecated: it is signed beside team so that an
	// app that still reads tenant (Circuit before teams step 5) keeps its
	// team scoping, and it is removed once Circuit reads team. Adding team
	// beside it is additive, so the contract stays at version 1.
	Tenant string `json:"tenant,omitempty"`
}

// ErrTeam is Mint's refusal of a team that ValidTeam refuses.
var ErrTeam = errors.New("assertion: the team must start with a lower-case letter and hold at most 64 lower-case letters, digits, hyphens and underscores")

// ValidTeam reports whether t is a team a note may carry: one to 64
// bytes, the first a lower-case ASCII letter and each other a lower-case
// ASCII letter, a digit, "-" or "_" (^[a-z][a-z0-9_-]{0,63}$). The letter
// first keeps a team from reading as a number, so that "0100" and "100"
// can never compare equal in a column with numeric affinity. The empty
// team, meaning none, is not valid here; Mint leaves it out instead.
func ValidTeam(t string) bool {
	if len(t) == 0 || len(t) > 64 || t[0] < 'a' || t[0] > 'z' {
		return false
	}
	for i := 1; i < len(t); i++ {
		c := t[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// checkTeam is Mint's check of a team: empty (none) or valid.
func checkTeam(t string) error {
	if t != "" && !ValidTeam(t) {
		return ErrTeam
	}
	return nil
}

// Signer mints assertions with one key, for one issuer.
type Signer struct {
	key    ed25519.PrivateKey
	kid    string
	iss    string
	header string // the encoded protected header, the same for every token
}

// NewSigner returns a signer for the 32-byte Ed25519 seed, naming issuer as
// iss. The error never quotes the seed.
func NewSigner(seed []byte, issuer string) (*Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("the signing key must be a %d-byte Ed25519 seed (got %d bytes)", ed25519.SeedSize, len(seed))
	}
	if issuer == "" {
		return nil, fmt.Errorf("the signing key needs an issuer, the gateway's origin")
	}
	key := ed25519.NewKeyFromSeed(seed)
	kid := Thumbprint(key.Public().(ed25519.PublicKey))
	h, err := json.Marshal(header{Alg: Alg, Typ: "JWT", Kid: kid})
	if err != nil {
		return nil, err
	}
	return &Signer{key: key, kid: kid, iss: issuer, header: b64.EncodeToString(h)}, nil
}

// KID is the key's id, its RFC 7638 thumbprint.
func (s *Signer) KID() string { return s.kid }

// PublicKey is the key's public half.
func (s *Signer) PublicKey() ed25519.PublicKey { return s.key.Public().(ed25519.PublicKey) }

// Mint returns a compact JWS for an admitted request to the app aud, with
// sub, roles and reader exactly as the gateway sends them in Remote-User,
// Remote-Roles and Remote-Reader, and the session's team, empty for none.
// It refuses a team ValidTeam refuses (ErrTeam), and signs nothing.
func (s *Signer) Mint(aud, sub, roles, reader, team string, now time.Time) (string, error) {
	if err := checkTeam(team); err != nil {
		return "", err
	}
	var jti [12]byte // 96 bits
	rand.Read(jti[:])
	iat := now.Unix()
	c, err := json.Marshal(Claims{
		Iss: s.iss, Aud: aud, Sub: sub, Roles: roles, Reader: reader,
		Iat: iat, Exp: iat + int64(Lifetime/time.Second), Jti: b64.EncodeToString(jti[:]),
		Team: team, Tenant: team,
	})
	if err != nil {
		// Claims holds only strings and integers, which always encode.
		panic(err)
	}
	signing := s.header + "." + b64.EncodeToString(c)
	return signing + "." + b64.EncodeToString(ed25519.Sign(s.key, []byte(signing))), nil
}

// Thumbprint is the RFC 7638 JWK thumbprint of an Ed25519 public key: the
// SHA-256 of its OKP JWK's required members (crv, kty, x) in lexicographic
// order with no whitespace, in base64url.
func Thumbprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + b64.EncodeToString(pub) + `"}`))
	return b64.EncodeToString(sum[:])
}

// KeyLine is the key's line in the published key set: its kid, a space, and
// the public key in base64url.
func KeyLine(pub ed25519.PublicKey) string {
	return Thumbprint(pub) + " " + b64.EncodeToString(pub)
}

// Generate makes a new key and returns its seed in hex (AUTH_SIGNING_KEY) and
// its line for the published key set.
func Generate() (seedHex, line string) {
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return hex.EncodeToString(seed), KeyLine(pub)
}

// ParseKeySet reads a published key set: one key per line as "kid x", where x
// is the public key in base64url. Blank lines and lines starting with # are
// skipped. A line whose kid is not the thumbprint of its key, a key of the
// wrong length and a kid listed twice are refused.
func ParseKeySet(r io.Reader) (map[string]ed25519.PublicKey, error) {
	set := map[string]ed25519.PublicKey{}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("line %d: want a kid and a public key, separated by a space", n)
		}
		raw, err := b64.DecodeString(f[1])
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("line %d: the public key is not %d bytes in base64url", n, ed25519.PublicKeySize)
		}
		pub := ed25519.PublicKey(raw)
		if weakKey(pub) {
			return nil, fmt.Errorf("line %d: the public key is a small-order or non-canonical point, which no real Ed25519 key is, and a signature under it can be forged", n)
		}
		if Thumbprint(pub) != f[0] {
			return nil, fmt.Errorf("line %d: the kid %s is not the thumbprint of its key, which is %s", n, f[0], Thumbprint(pub))
		}
		if _, dup := set[f[0]]; dup {
			return nil, fmt.Errorf("line %d: the kid %s is listed twice", n, f[0])
		}
		set[f[0]] = pub
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return set, nil
}

// ReadKeySet reads the published key set at path (see ParseKeySet).
func ReadKeySet(path string) (map[string]ed25519.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseKeySet(f)
}

// smallOrder holds the encodings of the eight points of small order on
// Ed25519, with the sign bit cleared (as libsodium's blocklist): the
// identity and the points of order 2, 4 and 8, and the two non-canonical
// encodings of order 1 and 4. Go's ed25519.Verify accepts a forged
// signature under such a key, so the published set refuses one (weakKey).
var smallOrder = [][32]byte{
	{0x00}, // y = 0, order 4
	{0x01}, // y = 1, the identity
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05}, // order 8
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a}, // order 8
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, // y = p-1, order 2
	{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, // y = p, non-canonical 0
	{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, // y = p+1, non-canonical 1
}

// weakKey reports whether pub is a point of small order, under either sign,
// a non-canonical encoding (y >= p), or not a point on the curve at all,
// none of which a real key can be.
func weakKey(pub ed25519.PublicKey) bool {
	if !onCurve(pub) {
		return true
	}
	var y [32]byte
	copy(y[:], pub)
	y[31] &= 0x7f
	for _, b := range smallOrder {
		if y == b {
			return true
		}
	}
	// y >= p = 2^255 - 19: every byte from 1 to 30 is 0xff, the top byte
	// (sign bit cleared) is 0x7f and the lowest byte is at least 0xed.
	if y[31] != 0x7f || y[0] < 0xed {
		return false
	}
	for _, b := range y[1:31] {
		if b != 0xff {
			return false
		}
	}
	return true
}

// curveP and curveD are Ed25519's field prime, 2^255 - 19, and its curve
// constant d = -121665/121666 mod p.
var (
	curveP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	curveD = func() *big.Int {
		inv := new(big.Int).ModInverse(big.NewInt(121666), curveP)
		d := new(big.Int).Mul(big.NewInt(-121665), inv)
		return d.Mod(d, curveP)
	}()
)

// onCurve reports whether pub decodes to a point on Ed25519 (RFC 8032
// section 5.1.3): x^2 = (y^2 - 1) / (d y^2 + 1) must have a square root,
// and x = 0 must not carry the sign bit. A canonical y is checked separately
// (weakKey).
func onCurve(pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	b := make([]byte, 32)
	for i := range b {
		b[i] = pub[31-i]
	}
	sign := b[0]>>7 == 1
	b[0] &= 0x7f
	y := new(big.Int).SetBytes(b)
	if y.Cmp(curveP) >= 0 {
		return true // left to the canonical check, which refuses it
	}
	y2 := new(big.Int).Mul(y, y)
	u := new(big.Int).Sub(y2, big.NewInt(1))
	u.Mod(u, curveP)
	v := new(big.Int).Mul(curveD, y2)
	v.Add(v, big.NewInt(1)).Mod(v, curveP)
	vinv := new(big.Int).ModInverse(v, curveP)
	if vinv == nil {
		return false
	}
	x2 := u.Mul(u, vinv)
	x2.Mod(x2, curveP)
	if x2.Sign() == 0 {
		return !sign
	}
	return new(big.Int).ModSqrt(x2, curveP) != nil
}
