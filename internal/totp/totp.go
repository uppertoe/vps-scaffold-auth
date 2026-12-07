// Package totp provides the optional admin second step: RFC 6238 time-based
// one-time passwords with HMAC-SHA1, six digits and a 30-second step, the
// parameters every authenticator app accepts. It uses the standard library
// only, and matches pquerna/otp v1.5.0, which it replaced, in its secrets,
// codes, checks and otpauth:// URLs. It is only exercised when
// TOTP_ENABLED=true.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	period     = 30 // seconds per step
	digits     = 6
	skew       = 1  // steps accepted either side of the current one
	secretSize = 20 // bytes, 160 bits, as RFC 4226 recommends for HMAC-SHA1
)

var b32NoPadding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Enrollment is the result of provisioning a new TOTP secret.
type Enrollment struct {
	Secret string // base32 secret to store
	URL    string // otpauth:// URL for QR codes / authenticator apps
}

// Enroll provisions a new TOTP secret for an account.
func Enroll(issuer, account string) (Enrollment, error) {
	raw := make([]byte, secretSize)
	if _, err := rand.Read(raw); err != nil {
		return Enrollment{}, err
	}
	secret := b32NoPadding.EncodeToString(raw)
	u, err := keyURL(issuer, account, secret)
	if err != nil {
		return Enrollment{}, err
	}
	return Enrollment{Secret: secret, URL: u}, nil
}

// KeyURL returns the otpauth:// URL for an existing base32 secret, so a
// secret waiting to be confirmed can be shown again without being stored a
// second time.
func KeyURL(issuer, account, secret string) (string, error) {
	raw, err := b32NoPadding.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return "", err
	}
	if len(raw) < minSecretSize {
		return "", errors.New("totp: the secret is too short")
	}
	return keyURL(issuer, account, b32NoPadding.EncodeToString(raw))
}

// keyURL writes the otpauth:// URL for a base32 secret. The query is in
// key order and escaped as a path is (a space is %20, not +), which some
// authenticator apps need; the URL is parsed and written again, as the
// library it replaced did, so the result is the same byte for byte.
func keyURL(issuer, account, secret string) (string, error) {
	if issuer == "" {
		return "", errors.New("totp: an issuer is required")
	}
	if account == "" {
		return "", errors.New("totp: an account name is required")
	}
	q := []struct{ k, v string }{
		{"algorithm", "SHA1"},
		{"digits", fmt.Sprint(digits)},
		{"issuer", issuer},
		{"period", fmt.Sprint(period)},
		{"secret", secret},
	}
	var b strings.Builder
	for i, p := range q {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.PathEscape(p.k) + "=" + url.PathEscape(p.v))
	}
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + account, RawQuery: b.String()}
	parsed, err := url.Parse(strings.TrimSpace(u.String()))
	if err != nil {
		return "", err
	}
	return parsed.String(), nil
}

// Validate reports whether code is currently valid for secret: the code for
// the current step, or for the step either side of it.
func Validate(code, secret string) bool {
	return validateAt(code, secret, time.Now())
}

// validateAt is Validate at t.
func validateAt(code, secret string, t time.Time) bool {
	_, ok := validateStepAt(code, secret, t)
	return ok
}

// ValidateStep is Validate, also reporting the step the code belongs to: the
// latest of the accepted steps whose code it is. A replay guard keeps that
// step, so the same code, or any code of an earlier step, is refused.
func ValidateStep(code, secret string) (int64, bool) {
	return validateStepAt(code, secret, time.Now())
}

// validateStepAt is ValidateStep at t. Every step accepted is checked, each in
// constant time, so the time taken does not show which step matched.
func validateStepAt(code, secret string, t time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != digits {
		return 0, false
	}
	key, ok := decodeSecret(secret)
	if !ok {
		return 0, false
	}
	step := stepAt(t)
	var at int64
	match := 0
	for d := int64(-skew); d <= skew; d++ {
		m := subtle.ConstantTimeCompare([]byte(hotp(key, uint64(step+d))), []byte(code))
		if m == 1 {
			at = step + d
		}
		match |= m
	}
	return at, match == 1
}

// MaxStep is the latest step Validate accepts now: the current step and the
// skew after it. A stored step far beyond it can only come from a clock that
// ran ahead.
func MaxStep() int64 { return stepAt(time.Now()) + skew }

// GenerateCode returns the code for secret at t.
func GenerateCode(secret string, t time.Time) (string, error) {
	key, ok := decodeSecret(secret)
	if !ok {
		return "", errors.New("totp: the secret is not valid base32")
	}
	return hotp(key, uint64(stepAt(t))), nil
}

// stepAt is the step t falls in, rounded down.
func stepAt(t time.Time) int64 {
	step := t.Unix() / period
	if t.Unix() < 0 && t.Unix()%period != 0 {
		step--
	}
	return step
}

// minSecretSize is the shortest key accepted: 80 bits, below which a code
// is too easy to work out. An empty secret would otherwise give an empty
// HMAC key, whose codes anyone can compute (pquerna/otp accepted one).
const minSecretSize = 10

// decodeSecret reads a stored base32 secret, tolerating surrounding spaces,
// lower case and missing padding. A key shorter than minSecretSize bytes is
// refused.
func decodeSecret(secret string) ([]byte, bool) {
	secret = strings.ToUpper(strings.TrimSpace(secret))
	if n := len(secret) % 8; n != 0 {
		secret += strings.Repeat("=", 8-n)
	}
	key, err := base32.StdEncoding.DecodeString(secret)
	return key, err == nil && len(key) >= minSecretSize
}

// hotp is the RFC 4226 code for counter: HMAC-SHA1, dynamic truncation, and
// the last six decimal digits.
func hotp(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0xf
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", digits, v%1_000_000)
}
