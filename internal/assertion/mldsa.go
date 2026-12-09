// The ML-DSA-87 assertion (contract version 2): the same claims as the
// Ed25519 assertion, signed with ML-DSA-87 (FIPS 204) as RFC 9964 defines it
// for JOSE, sent in its own header beside Remote-Assertion.

package assertion

import (
	"bufio"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// AlgMLDSA87 is RFC 9964's JOSE alg for ML-DSA-87, the only algorithm the
// ML-DSA signer uses and the only one a verifier of its header should accept.
const AlgMLDSA87 = "ML-DSA-87"

// b64Strict is base64url without padding that refuses set spare bits, so a
// published key has exactly one spelling.
var b64Strict = b64.Strict()

// MLDSASigner mints ML-DSA-87 assertions with one key, for one issuer.
type MLDSASigner struct {
	key    *mldsa.PrivateKey
	kid    string
	iss    string
	header string // the encoded protected header, the same for every token
}

// NewMLDSASigner returns a signer for the 32-byte ML-DSA-87 seed, which RFC
// 9964 makes the only form of the private key, naming issuer as iss. The
// expanded key exists only in memory. The error never quotes the seed.
func NewMLDSASigner(seed []byte, issuer string) (*MLDSASigner, error) {
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("the ML-DSA-87 signing key must be a %d-byte seed (got %d bytes)", mldsa.PrivateKeySize, len(seed))
	}
	if issuer == "" {
		return nil, fmt.Errorf("the signing key needs an issuer, the gateway's origin")
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, fmt.Errorf("the ML-DSA-87 signing key: %v", err)
	}
	kid := ThumbprintMLDSA87(key.PublicKey().Bytes())
	h, err := json.Marshal(header{Alg: AlgMLDSA87, Typ: "JWT", Kid: kid})
	if err != nil {
		return nil, err
	}
	return &MLDSASigner{key: key, kid: kid, iss: issuer, header: b64.EncodeToString(h)}, nil
}

// KID is the key's id, its RFC 7638 thumbprint as an AKP JWK.
func (s *MLDSASigner) KID() string { return s.kid }

// PublicKey is the key's public half, as FIPS 204 encodes it.
func (s *MLDSASigner) PublicKey() []byte { return s.key.PublicKey().Bytes() }

// Mint returns a compact JWS for an admitted request to the app aud, with
// the same claims Signer.Mint gives, signed with ML-DSA-87: pure ML-DSA over
// the JWS signing input with an empty context (RFC 9964 section 5), hedged,
// so that each signature draws fresh randomness. Like Signer.Mint, it
// refuses a team ValidTeam refuses.
func (s *MLDSASigner) Mint(aud, sub, roles, reader, team string, now time.Time) (string, error) {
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
	return signing + "." + b64.EncodeToString(s.sign([]byte(signing))), nil
}

// sign signs the JWS signing input. Sign with nil opts signs the message
// directly (pure ML-DSA) with an empty context, and is the hedged variant,
// which mixes fresh randomness into every signature; the reader argument is
// ignored. SignDeterministic is never used.
func (s *MLDSASigner) sign(input []byte) []byte {
	sig, err := s.key.Sign(nil, input, nil)
	if err != nil {
		// Sign fails only for a pre-hashed message or a context longer than
		// 255 bytes, and this passes neither.
		panic(err)
	}
	return sig
}

// ThumbprintMLDSA87 is the RFC 7638 thumbprint of an ML-DSA-87 public key as
// an AKP JWK (RFC 9964 section 6): the SHA-256 of its required members alg,
// kty and pub, in that order with no whitespace, in base64url.
func ThumbprintMLDSA87(pub []byte) string {
	sum := sha256.Sum256([]byte(`{"alg":"` + AlgMLDSA87 + `","kty":"AKP","pub":"` + b64.EncodeToString(pub) + `"}`))
	return b64.EncodeToString(sum[:])
}

// KeyLineMLDSA87 is the key's line in the ML-DSA-87 key file: its kid, a
// space, and the public key in base64url.
func KeyLineMLDSA87(pub []byte) string {
	return ThumbprintMLDSA87(pub) + " " + b64.EncodeToString(pub)
}

// GenerateMLDSA87 makes a new ML-DSA-87 key and returns its seed in hex
// (AUTH_SIGNING_KEY_ML_DSA_87) and its line for the key file.
func GenerateMLDSA87() (seedHex, line string, err error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(key.Bytes()), KeyLineMLDSA87(key.PublicKey().Bytes()), nil
}

// ParseKeySetMLDSA87 reads an ML-DSA-87 key file (signing-keys-ml-dsa-87.pub):
// one key per line as "kid pub", where pub is the 2,592-byte public key in
// base64url without padding. Blank lines and lines starting with # are
// skipped. A line that is not two fields, a key that is not exactly 2,592
// bytes in strict base64url, a key FIPS 204's decoding refuses, a kid that
// is not the thumbprint of its key, and a kid listed twice are refused. The
// file holds ML-DSA-87 keys alone, so the algorithm is never inferred from a
// key.
func ParseKeySetMLDSA87(r io.Reader) (map[string]*mldsa.PublicKey, error) {
	set := map[string]*mldsa.PublicKey{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 8*1024), 64*1024)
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
		raw, err := b64Strict.DecodeString(f[1])
		if err != nil || len(raw) != mldsa.MLDSA87PublicKeySize {
			return nil, fmt.Errorf("line %d: the public key is not %d bytes in base64url", n, mldsa.MLDSA87PublicKeySize)
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
		if err != nil {
			return nil, fmt.Errorf("line %d: the public key is not an ML-DSA-87 key: %v", n, err)
		}
		if ThumbprintMLDSA87(raw) != f[0] {
			return nil, fmt.Errorf("line %d: the kid %s is not the thumbprint of its key, which is %s", n, f[0], ThumbprintMLDSA87(raw))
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

// ReadKeySetMLDSA87 reads the ML-DSA-87 key file at path (see
// ParseKeySetMLDSA87).
func ReadKeySetMLDSA87(path string) (map[string]*mldsa.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseKeySetMLDSA87(f)
}
