// Package secretbox provides authenticated encryption (AES-256-GCM) for the
// small reversible secrets the service must persist: break-glass tokens and
// admin TOTP seeds. Nothing reversible is stored in clear, so a stolen SQLite
// file is inert without the key.
//
// The key is DATA_ENCRYPTION_KEY, apart from session signing. DeriveKey gives
// the key that releases before it was required derived from the session
// secret; the gateway uses it only to seal again, with DATA_ENCRYPTION_KEY,
// what such a release sealed (internal/server/sealed_reseal.go).
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

// version prefixes every ciphertext so the format can evolve. Open refuses a
// value without it.
const version = "v1:"

// kdfInfo domain-separates the derived encryption key from the raw session
// secret used for cookie signing.
const kdfInfo = "vps-auth/data-encryption/v1"

// ErrNotSealed is returned by Open for a value without the version prefix,
// which Seal did not produce. Nothing is stored in clear, so such a value is
// refused rather than used.
var ErrNotSealed = errors.New("secretbox: value is not sealed")

var b64 = base64.RawURLEncoding

// Box seals and opens secrets with a fixed 32-byte key.
type Box struct {
	gcm cipher.AEAD
}

// New builds a Box from a 32-byte AES-256 key.
func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("secretbox: key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{gcm: gcm}, nil
}

// DeriveKey derives a 32-byte key from a high-entropy secret via HMAC-SHA256:
// the at-rest key of a gateway that ran without DATA_ENCRYPTION_KEY.
//
// Transitional, to be removed after 30 June 2027: only the start-up re-seal
// (internal/server/sealed_reseal.go) uses it, for a database last run by a
// release before DATA_ENCRYPTION_KEY was required. Remove it with
// resealDerived and store.ResealSecrets once every gateway has started on a
// release that re-seals; keep the secret_reseals table, which an older
// release ignores.
func DeriveKey(secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(kdfInfo))
	return mac.Sum(nil) // 32 bytes
}

// Seal encrypts plaintext and returns "v1:" + base64(nonce||ciphertext).
func (b *Box) Seal(plaintext string) (string, error) {
	nonce := make([]byte, b.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := b.gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return version + b64.EncodeToString(sealed), nil
}

// Open reverses Seal. A value without the version prefix yields ErrNotSealed
// and no plaintext.
func (b *Box) Open(token string) (string, error) {
	if len(token) < len(version) || token[:len(version)] != version {
		return "", ErrNotSealed
	}
	raw, err := b64.DecodeString(token[len(version):])
	if err != nil {
		return "", fmt.Errorf("secretbox: malformed ciphertext: %w", err)
	}
	ns := b.gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("secretbox: ciphertext too short")
	}
	nonce, ct := raw[:ns], raw[ns:]
	plaintext, err := b.gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("secretbox: decrypt failed: %w", err)
	}
	return string(plaintext), nil
}
