// Checks on a loaded Config: secrets, the members listener, and consistency.

package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// secrets lists every secret the gateway holds other than the member
// readers' tokens, as written in the environment.
func (c *Config) secrets() []string {
	out := []string{string(c.SessionSecret), c.SMTPPassword, c.ResendAPIKey, c.FeedAlertToken,
		strings.TrimSpace(getenv("DATA_ENCRYPTION_KEY", "")), strings.TrimSpace(getenv("DATA_ENCRYPTION_KEY_PREVIOUS", "")),
		strings.TrimSpace(getenv("AUTH_SIGNING_KEY", "")), strings.TrimSpace(getenv("AUTH_SIGNING_KEY_ML_DSA_87", ""))}
	for _, k := range [][]byte{c.DataEncryptionKey, c.DataEncryptionKeyPrevious, c.SigningKey, c.SigningKeyMLDSA87} {
		if len(k) > 0 {
			out = append(out, hex.EncodeToString(k), string(k))
		}
	}
	for _, f := range c.GroupFeeds {
		out = append(out, f.Token)
	}
	return out
}

// membersListen sets the members listener's address and the alias whose
// addresses the public listener refuses. The alias is always set, so an app
// on a members network never reaches the public listener, whatever the
// settings; the listener's address is set whenever MEMBER_READERS_FILE is,
// even with no usable reader. A LISTEN_ADDR on the members port is logged,
// and the gateway then runs without the members listener.
func (c *Config) membersListen(logf func(string, ...any)) {
	c.MembersAlias, _, _ = net.SplitHostPort(DefaultMembersListenAddr)
	if c.MemberReadersFile == "" {
		return
	}
	c.MembersReadersSet = true
	if sameListener(DefaultMembersListenAddr, c.ListenAddr) {
		logf("ERROR members endpoint: LISTEN_ADDR uses the members endpoint's port, %s, which Caddy must never reach; the gateway runs without the members listener", DefaultMembersListenAddr)
		return
	}
	c.MembersListenAddr = DefaultMembersListenAddr
}

// minTOTPSetupCode is the shortest TOTP_SETUP_CODE accepted.
const minTOTPSetupCode = 32

// minTOTPSetupBits is the least a TOTP_SETUP_CODE may carry (ASVS V11.5.1):
// 32 hex characters, as -init and openssl rand -hex 16 make.
const minTOTPSetupBits = 128

// MaxOTPTTL is the longest an emailed code may live (ASVS V6.5.5).
const MaxOTPTTL = 10 * time.Minute

// setupCodeLength is the shortest a setup code written in code's alphabet
// may be and still carry minTOTPSetupBits, and never under
// minTOTPSetupCode. The code is compared as it is written (its hash), so
// each character carries at most what its alphabet allows: decimal digits
// carry log2(10) bits each, hex digits 4, and anything else at least as
// much as hex. The alphabet is the smallest of these that holds every
// character, so 32 decimal digits (106 bits) are refused while 32 hex
// characters, or 32 of a wider alphabet, pass.
func setupCodeLength(code string) int {
	for _, r := range code {
		if r < '0' || r > '9' {
			return max(minTOTPSetupCode, minTOTPSetupBits/4)
		}
	}
	return max(minTOTPSetupCode, int(math.Ceil(minTOTPSetupBits/math.Log2(10))))
}

func (c *Config) validate() error {
	if len(c.SessionSecret) < 32 {
		return fmt.Errorf("SESSION_SECRET must be at least 32 bytes (got %d); generate one with: openssl rand -hex 32", len(c.SessionSecret))
	}
	// Length alone doesn't imply entropy: a 32-char run like "aaaa…a" passes the
	// check above but is trivially guessable. Require a spread of distinct bytes.
	// This catches a repeated or typed string; it is not a test of randomness,
	// and a secret must come from a generator (openssl rand -hex 32).
	// A real secret (openssl rand -hex 32 → 16 distinct hex symbols; base64/raw →
	// far more) clears this easily; only degenerate/repeated strings fail.
	if n := distinctBytes(c.SessionSecret); n < 10 {
		return fmt.Errorf("SESSION_SECRET looks low-entropy (%d distinct bytes); generate one with: openssl rand -hex 32", n)
	}
	// The first-administrator setup code is checked as SESSION_SECRET is: it
	// is typed once at the admin door, so 32 characters, of a spread no typed
	// phrase or repeated run reaches.
	if c.TOTPSetupCode != "" {
		if n, least := len(c.TOTPSetupCode), setupCodeLength(c.TOTPSetupCode); n < least {
			return fmt.Errorf("TOTP_SETUP_CODE must be at least %d characters (got %d); generate one with: openssl rand -hex 16", least, n)
		}
		if n := distinctBytes([]byte(c.TOTPSetupCode)); n < 10 {
			return fmt.Errorf("TOTP_SETUP_CODE looks low-entropy (%d distinct characters); generate one with: openssl rand -hex 16", n)
		}
	}
	if len(c.AdminEmails) == 0 {
		return fmt.Errorf("ADMIN_EMAILS must be set")
	}
	// Without TOTP the admin door asks for nothing more than the emailed
	// code, so anyone who can read an administrator's inbox holds the admin
	// pages. That is always refused.
	if len(c.AdminEmails) > 0 && !c.TOTPEnabled {
		return fmt.Errorf("TOTP_ENABLED is off, so an emailed code alone would open the admin pages for every address in ADMIN_EMAILS; " +
			"set TOTP_ENABLED=true, and TOTP_SETUP_CODE for the first administrator (openssl rand -hex 16)")
	}
	if c.AppRolesFile == "" {
		return fmt.Errorf("APP_ROLES_FILE must be set: staff, members and guests are decided by the app roles")
	}
	if c.Domain == "" {
		return fmt.Errorf("DOMAIN must be set")
	}
	if c.PublicURL == "" {
		return fmt.Errorf("AUTH_PUBLIC_URL must be set")
	}
	if err := ValidPublicURL(c.PublicURL); err != nil {
		return err
	}
	switch c.EmailBackend {
	case "log":
		// The log backend writes every OTP code to the process log (see
		// email/log.go) -- anyone with log-read access could mint a session.
		// It is dev/CI only, so refuse it unless the operator has also opted
		// into the insecure-cookie dev mode. This keeps the config fail-closed:
		// a production box (Secure cookies) that never set EMAIL_BACKEND, or set
		// it to log by mistake, will not boot leaking codes.
		if !c.CookieInsecure {
			return fmt.Errorf("EMAIL_BACKEND=log writes OTP codes to the process log and is dev-only; set EMAIL_BACKEND=smtp or resend for production (or COOKIE_INSECURE=true for local dev)")
		}
	case "smtp":
		if c.SMTPHost == "" || c.EmailFrom == "" {
			return fmt.Errorf("EMAIL_BACKEND=smtp requires SMTP_HOST and EMAIL_FROM")
		}
	case "resend":
		if c.ResendAPIKey == "" || c.EmailFrom == "" {
			return fmt.Errorf("EMAIL_BACKEND=resend requires RESEND_API_KEY and EMAIL_FROM")
		}
	default:
		return fmt.Errorf("EMAIL_BACKEND must be one of: log, smtp, resend (got %q)", c.EmailBackend)
	}
	// Floor of 6: a 4-digit code (10^4 keyspace) is brute-forceable within the
	// attempt cap + resends over a code's lifetime. 6 digits (10^6) is the default.
	if c.OTPLength < 6 || c.OTPLength > 10 {
		return fmt.Errorf("OTP_LENGTH must be between 6 and 10 (got %d)", c.OTPLength)
	}
	if c.OTPMaxAttempts < 1 {
		return fmt.Errorf("OTP_MAX_ATTEMPTS must be >= 1 (got %d)", c.OTPMaxAttempts)
	}
	if c.OTPMaxTotalAttempts < c.OTPMaxAttempts {
		return fmt.Errorf("OTP_MAX_TOTAL_ATTEMPTS must be >= OTP_MAX_ATTEMPTS (got %d < %d)", c.OTPMaxTotalAttempts, c.OTPMaxAttempts)
	}
	// The daily cap must leave room for one network's whole budget at one
	// code, or a person who mistypes would be stopped for the day by the cap
	// before the per-network limit tells them to ask for a new code.
	if c.OTPMaxDailyWrong < c.OTPMaxAttempts {
		return fmt.Errorf("OTP_MAX_ATTEMPTS must be at most %d, the daily cap on wrong codes for one address (got %d)", c.OTPMaxDailyWrong, c.OTPMaxAttempts)
	}
	// A code that expires before its resend unlocks could never be resent.
	if c.OTPResendCooldown >= c.OTPTTL {
		return fmt.Errorf("OTP_TTL must be longer than %s, the time before a new code may replace a live one (got %s)", c.OTPResendCooldown, c.OTPTTL)
	}
	// An emailed code lives at most ten minutes (ASVS V6.5.5).
	if c.OTPTTL > MaxOTPTTL {
		return fmt.Errorf("OTP_TTL must be at most %s (got %s)", MaxOTPTTL, c.OTPTTL)
	}
	if c.TOTPEnabled && c.TOTPIssuer == "" {
		c.TOTPIssuer = c.Domain
	}
	// The issuer is written into the otpauth:// URL's label and query as it
	// is, and the escaping there leaves & and = alone, so one of these
	// characters could add a parameter (a second secret, say) or split the
	// label. DOMAIN, the default, never holds one.
	if strings.ContainsAny(c.TOTPIssuer, "&=?#:%") {
		return fmt.Errorf("TOTP_ISSUER must not contain any of & = ? # : %%, which would change the authenticator app's link (got %q)", c.TOTPIssuer)
	}
	if c.SessionRememberTTL < c.SessionTTL {
		return fmt.Errorf("SESSION_REMEMBER_TTL (%s) must be >= SESSION_TTL (%s)", c.SessionRememberTTL, c.SessionTTL)
	}
	if c.SessionMaxAge < c.SessionRememberTTL {
		return fmt.Errorf("SESSION_MAX_AGE (%s) must be >= SESSION_REMEMBER_TTL (%s), or a remembered session ends before the time it promised", c.SessionMaxAge, c.SessionRememberTTL)
	}
	if c.SessionRenew >= c.SessionTTL {
		return fmt.Errorf("SESSION_RENEW_AFTER (%s) must be less than SESSION_TTL (%s), or a session expires before it can slide-renew", c.SessionRenew, c.SessionTTL)
	}
	return nil
}

// publicHost is a host AUTH_PUBLIC_URL may name: a DNS name or an IPv4
// address, or an IPv6 literal in brackets, with an optional port. No
// wildcard, and nothing that would end a source in the admin pages'
// Content-Security-Policy, which names this origin.
var publicHost = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(:[0-9]{1,5})?$`)

// ValidPublicURL reports whether AUTH_PUBLIC_URL is an origin: an http or
// https scheme and a host, with an optional port of at most 65535 and an
// optional trailing "/", and nothing else: no user name or password, path,
// query or fragment, not even an empty "?" or "#".
func ValidPublicURL(public string) error {
	const only = "AUTH_PUBLIC_URL must be only a scheme and a host, with an optional port, such as https://auth.example.org"
	u, err := url.Parse(public)
	switch {
	case err != nil:
		return fmt.Errorf("AUTH_PUBLIC_URL is not a URL: %v", err)
	case u.Scheme != "https" && u.Scheme != "http":
		return fmt.Errorf("AUTH_PUBLIC_URL must start with https:// (or http:// for local use)")
	case u.Host == "" || !publicHost.MatchString(u.Host):
		return fmt.Errorf("AUTH_PUBLIC_URL must name a host, such as https://auth.example.org, with no wildcard")
	case u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") || strings.ContainsAny(public, "?#"):
		return errors.New(only)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("AUTH_PUBLIC_URL's port must be between 1 and 65535")
		}
	}
	return nil
}
