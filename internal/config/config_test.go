//go:build !demo

package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// setValid sets a minimal valid environment; individual tests override pieces.
func setValid(t *testing.T) {
	t.Helper()
	t.Setenv("AUTH_PUBLIC_URL", "https://auth.example.com")
	t.Setenv("DOMAIN", "example.com")
	t.Setenv("ADMIN_EMAILS", "admin@example.com")
	t.Setenv("APP_ROLES_FILE", "/etc/vps-auth/app-roles.tsv")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef") // 32 bytes
	t.Setenv("DATA_ENCRYPTION_KEY", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", "")
	t.Setenv("EMAIL_BACKEND", "log")
	// The log backend is dev-only (it writes OTP codes to the process log) and
	// is gated behind the insecure-cookie dev flag; a minimal *valid* config
	// using it must therefore also be in dev mode.
	t.Setenv("COOKIE_INSECURE", "true")
	// Administrators need the admin second step; TestAdminsWithoutTOTPAreRefused
	// is about that.
	t.Setenv("TOTP_ENABLED", "true")
}

// Administrators with TOTP off would open the admin pages with an emailed
// code alone, so the gateway always refuses to start that way, and the
// refusal says why. The retired opt-out changes nothing.
func TestAdminsWithoutTOTPAreRefused(t *testing.T) {
	setValid(t)
	t.Setenv("TOTP_ENABLED", "false")
	for _, optOut := range []string{"", "true"} {
		t.Setenv("ALLOW_ADMIN_WITHOUT_TOTP", optOut)
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "emailed code alone would open the admin pages") || !strings.Contains(err.Error(), "set TOTP_ENABLED=true") {
			t.Fatalf("Load with administrators and TOTP off (ALLOW_ADMIN_WITHOUT_TOTP=%q): %v, want a refusal that says why", optOut, err)
		}
	}
	t.Setenv("TOTP_ENABLED", "true")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load with TOTP on: %v", err)
	}
	if len(c.RetiredSet) != 1 || c.RetiredSet[0] != "ALLOW_ADMIN_WITHOUT_TOTP" {
		t.Errorf("RetiredSet = %v, want the opt-out named for the start warning", c.RetiredSet)
	}
}

// The daily caps, the proof of work's difficulty and the resend cooldown are
// fixed. OTP_MAX_ATTEMPTS must leave room under the daily cap, and OTP_TTL
// must outlast the cooldown.
func TestBudgetsAreFixed(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.OTPMaxDailyWrong != 20 || c.OTPMaxDailyWrongSite != 200 || c.OTPPoWBits != DefaultOTPPoWBits || c.OTPResendCooldown != time.Minute || c.AuditRetention != 365*24*time.Hour {
		t.Errorf("budgets = %d, %d, %d, %s, %s", c.OTPMaxDailyWrong, c.OTPMaxDailyWrongSite, c.OTPPoWBits, c.OTPResendCooldown, c.AuditRetention)
	}
	t.Setenv("OTP_MAX_ATTEMPTS", "21")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "OTP_MAX_ATTEMPTS must be at most 20") {
		t.Errorf("OTP_MAX_ATTEMPTS=21: %v, want a refusal", err)
	}
	t.Setenv("OTP_MAX_ATTEMPTS", "20")
	if _, err := Load(); err != nil {
		t.Errorf("OTP_MAX_ATTEMPTS=20: %v", err)
	}
	t.Setenv("OTP_TTL", "1m")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "OTP_TTL must be longer than 1m0s") {
		t.Errorf("OTP_TTL=1m: %v, want a refusal", err)
	}
}

// An emailed code lives at most ten minutes (ASVS V6.5.5). Ten minutes, the
// default and what every live gateway sets, is accepted.
func TestOTPTTLIsAtMostTenMinutes(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{"", true},
		{"10m", true},
		{"5m", true},
		{"10m1s", false},
		{"11m", false},
		{"1h", false},
	} {
		setValid(t)
		t.Setenv("OTP_TTL", tc.value)
		_, err := Load()
		if (err == nil) != tc.ok {
			t.Errorf("OTP_TTL=%q: err=%v, want ok=%v", tc.value, err, tc.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "OTP_TTL must be at most 10m0s") {
			t.Errorf("OTP_TTL=%q: %v, want the refusal to name the bound", tc.value, err)
		}
	}
}

func TestLoadDisplayTimezone(t *testing.T) {
	setValid(t)
	t.Setenv("DISPLAY_TIMEZONE", "Australia/Melbourne")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.DisplayLocation == nil || c.DisplayLocation.String() != "Australia/Melbourne" {
		t.Errorf("DisplayLocation = %v, want Australia/Melbourne", c.DisplayLocation)
	}
}

func TestLoadDisplayTimezoneDefaultsUTC(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.DisplayLocation != time.UTC {
		t.Errorf("DisplayLocation = %v, want UTC", c.DisplayLocation)
	}
}

func TestLoadDisplayTimezoneInvalidFails(t *testing.T) {
	setValid(t)
	t.Setenv("DISPLAY_TIMEZONE", "Mars/Olympus")
	if _, err := Load(); err == nil {
		t.Error("expected error for an invalid DISPLAY_TIMEZONE")
	}
}

func TestLoadLogBackendRequiresInsecure(t *testing.T) {
	setValid(t)
	t.Setenv("COOKIE_INSECURE", "false")
	if _, err := Load(); err == nil {
		t.Error("expected error: EMAIL_BACKEND=log must be refused without COOKIE_INSECURE=true")
	}
}

func TestLoadValid(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.CookieDomain != ".example.com" {
		t.Errorf("CookieDomain default = %q, want .example.com", c.CookieDomain)
	}
	if c.OTPLength != 6 || c.SessionTTL == 0 {
		t.Errorf("defaults not applied: OTPLength=%d SessionTTL=%v", c.OTPLength, c.SessionTTL)
	}
}

func TestLoadShortSecretFails(t *testing.T) {
	setValid(t)
	t.Setenv("SESSION_SECRET", "tooshort")
	if _, err := Load(); err == nil {
		t.Error("expected error for short SESSION_SECRET")
	}
}

// Without the allow-list, staff come from domain groups that an
// administrator sets up, so ADMIN_EMAILS is required; ALLOWED_EMAIL_DOMAINS
// no longer stands in for it.
func TestLoadNoAudienceFails(t *testing.T) {
	setValid(t)
	t.Setenv("ALLOWED_EMAIL_DOMAINS", "example.com")
	t.Setenv("ADMIN_EMAILS", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "ADMIN_EMAILS") {
		t.Errorf("Load without ADMIN_EMAILS: %v, want a refusal naming ADMIN_EMAILS", err)
	}
}

// The app roles decide who is staff, a member or a guest, so the gateway
// refuses to start without them.
func TestLoadRequiresAppRolesFile(t *testing.T) {
	setValid(t)
	t.Setenv("APP_ROLES_FILE", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "APP_ROLES_FILE") {
		t.Errorf("Load without APP_ROLES_FILE: %v, want a refusal naming it", err)
	}
}

func TestLoadBadEmailBackendFails(t *testing.T) {
	setValid(t)
	t.Setenv("EMAIL_BACKEND", "carrierpigeon")
	if _, err := Load(); err == nil {
		t.Error("expected error for unknown EMAIL_BACKEND")
	}
}

func TestLoadSMTPRequiresHost(t *testing.T) {
	setValid(t)
	t.Setenv("EMAIL_BACKEND", "smtp")
	t.Setenv("EMAIL_FROM", "auth@example.com")
	// no SMTP_HOST
	if _, err := Load(); err == nil {
		t.Error("expected error for smtp backend without SMTP_HOST")
	}
}

// The built-in session lifetimes: one hour of inactivity, renewed after 30
// minutes, 24 hours when kept signed in, and a cap of the longer of
// SESSION_REMEMBER_TTL and seven days. The cap's default is unchanged
// because two live servers rely on it.
func TestSessionDefaults(t *testing.T) {
	setValid(t)
	for _, k := range []string{"SESSION_TTL", "SESSION_RENEW_AFTER", "SESSION_REMEMBER_TTL", "SESSION_MAX_AGE"} {
		t.Setenv(k, "")
	}
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.SessionTTL != time.Hour || c.SessionRenew != 30*time.Minute || c.SessionRememberTTL != 24*time.Hour || c.SessionMaxAge != 7*24*time.Hour {
		t.Errorf("session defaults: TTL=%v Renew=%v Remember=%v MaxAge=%v", c.SessionTTL, c.SessionRenew, c.SessionRememberTTL, c.SessionMaxAge)
	}
	// A server that sets only the longer lifetimes keeps starting: the
	// default renewal stays below any SESSION_TTL above 30 minutes, and the
	// default cap follows SESSION_REMEMBER_TTL.
	t.Setenv("SESSION_TTL", "12h")
	t.Setenv("SESSION_REMEMBER_TTL", "720h")
	c, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.SessionRenew != 30*time.Minute || c.SessionMaxAge != 720*time.Hour {
		t.Errorf("with longer lifetimes set: Renew=%v MaxAge=%v", c.SessionRenew, c.SessionMaxAge)
	}
}

func TestRenewMustBeBelowTTL(t *testing.T) {
	setValid(t)
	t.Setenv("SESSION_TTL", "1h")
	t.Setenv("SESSION_RENEW_AFTER", "2h") // >= TTL: a session would expire before it could renew
	if _, err := Load(); err == nil {
		t.Error("expected error when SESSION_RENEW_AFTER >= SESSION_TTL")
	}
}

func TestResendCooldownDefault(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.OTPResendCooldown.Seconds() != 60 {
		t.Errorf("OTPResendCooldown default = %v, want 60s", c.OTPResendCooldown)
	}
}

func TestRateLimitParsing(t *testing.T) {
	setValid(t)
	t.Setenv("RATELIMIT_PER_EMAIL", "3/10m")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.RateLimitPerEmail.Count != 3 || c.RateLimitPerEmail.Window.Minutes() != 10 {
		t.Errorf("RateLimitPerEmail = %+v", c.RateLimitPerEmail)
	}
}

func TestBreakGlassRateLimitDefault(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	// Default: its own generous rule, distinct from the login per-IP limit.
	if c.RateLimitBreakGlassPerIP.Count != 60 || c.RateLimitBreakGlassPerIP.Window != 5*time.Minute {
		t.Errorf("default RateLimitBreakGlassPerIP = %+v", c.RateLimitBreakGlassPerIP)
	}
}

func TestRateLimitBadFormatFails(t *testing.T) {
	setValid(t)
	t.Setenv("RATELIMIT_PER_IP", "lots")
	if _, err := Load(); err == nil {
		t.Error("expected error for malformed rate limit")
	}
}

func TestLoadRejectsLowEntropySecret(t *testing.T) {
	setValid(t)
	// 32 bytes, but a single repeated character — passes length, fails entropy.
	t.Setenv("SESSION_SECRET", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if _, err := Load(); err == nil {
		t.Error("expected error for a low-entropy SESSION_SECRET")
	}
}

func TestLoadRejectsShortOTPLength(t *testing.T) {
	setValid(t)
	t.Setenv("OTP_LENGTH", "4")
	if _, err := Load(); err == nil {
		t.Error("expected error for OTP_LENGTH below the floor of 6")
	}
}

func TestOTPEmailSubjectDefault(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.OTPEmailSubject != "{code} is your sign-in code" {
		t.Errorf("OTPEmailSubject = %q, want the code-led default", c.OTPEmailSubject)
	}
}

func TestOTPEmailSubjectOverride(t *testing.T) {
	setValid(t)
	t.Setenv("OTP_EMAIL_SUBJECT", "Login - {brand}")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.OTPEmailSubject != "Login - {brand}" {
		t.Errorf("OTPEmailSubject = %q, want the override verbatim", c.OTPEmailSubject)
	}
}

// The settings retired with the guests release are unknown: the gateway
// starts, whatever their value, even one the old validation refused, and the
// configuration is the same as without them.
func TestRetiredSettingsAreIgnored(t *testing.T) {
	setValid(t)
	want, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ALLOWED_EMAIL_DOMAINS", "*")
	t.Setenv("OPEN_REGISTRATION_HOSTS", "https://evil.com:443/x")
	got, err := Load()
	if err != nil {
		t.Fatalf("Load with retired settings: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the retired settings changed the configuration:\n got %+v\nwant %+v", got, want)
	}
}

// A boolean setting that is not a boolean refuses to start rather than
// silently taking its default: TOTP_ENABLED=yes must not run with TOTP off.
func TestMalformedBooleanRefused(t *testing.T) {
	for _, key := range []string{"TOTP_ENABLED", "COOKIE_INSECURE", "ALLOW_APEX_REDIRECT"} {
		t.Run(key, func(t *testing.T) {
			setValid(t)
			t.Setenv(key, "yes")
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("Load with %s=yes: err = %v, want an error naming %s", key, err, key)
			}
		})
	}
	setValid(t)
	t.Setenv("TOTP_ENABLED", " True ")
	c, err := Load()
	if err != nil || !c.TOTPEnabled {
		t.Fatalf("TOTP_ENABLED=' True ': cfg=%v err=%v, want enabled", c != nil && c.TOTPEnabled, err)
	}
}

// A retired setting left in place is reported for the start-up warning and
// otherwise ignored: the gateway starts, with the same configuration as
// without it.
func TestRetiredSettingsAreReportedAndIgnored(t *testing.T) {
	setValid(t)
	without, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(without.RetiredSet) != 0 {
		t.Errorf("RetiredSet = %v, want none", without.RetiredSet)
	}
	var names []string
	for _, r := range RetiredSettings {
		t.Setenv(r.Name, "records_admin, planka-admins")
		names = append(names, r.Name)
		if r.Warning == "" || !strings.Contains(r.Warning, r.Name) {
			t.Errorf("the warning for %s does not name it: %q", r.Name, r.Warning)
		}
	}
	with, err := Load()
	if err != nil {
		t.Fatalf("Load with retired settings: %v", err)
	}
	if !reflect.DeepEqual(with.RetiredSet, names) {
		t.Errorf("RetiredSet = %v, want %v", with.RetiredSet, names)
	}
	with.RetiredSet = nil
	if !reflect.DeepEqual(with, without) {
		t.Error("a retired setting changed the configuration")
	}
}

// TOTP_SETUP_CODE, when set, is checked as SESSION_SECRET is: long enough,
// and not a repeated or typed run. Unset is accepted.
func TestLoadChecksTheFirstAdministratorCode(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{"", true},
		{"3f9a1c07be52d84e6a0b9c13f7e2d5a8", true},
		{"3f9a1c07be52d84e6a0b9c13f7e2d5a", false},  // 31 characters
		{"abababababababababababababababab", false}, // 32, two distinct
		{"  3f9a1c07be52d84e6a0b9c13f7e2d5a8  ", true},
		// At least 128 bits (ASVS V11.5.1): 32 decimal digits carry 106, so
		// a code of digits alone needs 39.
		{"31415926535897932384626433832795", false},
		{"31415926535897932384626433832795028841", false}, // 38 digits
		{"314159265358979323846264338327950288419", true}, // 39 digits
		{"3F9A1C07BE52D84E6A0B9C13F7E2D5A8", true},        // 32 hex, upper case
		{"kQ7_x2Lp9ZrT4mWv8NbY3cHs6JdF1gAe", true},        // 32 of base64url
	} {
		setValid(t)
		t.Setenv("TOTP_SETUP_CODE", tc.value)
		c, err := Load()
		if (err == nil) != tc.ok {
			t.Errorf("TOTP_SETUP_CODE=%q: err=%v, want ok=%v", tc.value, err, tc.ok)
		}
		if err == nil && c.TOTPSetupCode != strings.TrimSpace(tc.value) {
			t.Errorf("TOTP_SETUP_CODE=%q read as %q", tc.value, c.TOTPSetupCode)
		}
	}
}

// AUTH_PUBLIC_URL must be an origin, an http or https scheme and a host with
// an optional port, since the admin pages' Content-Security-Policy names it:
// no wildcard, path, query or fragment, not even an empty "?" or "#", and no
// port over 65535.
func TestLoadValidatesPublicURL(t *testing.T) {
	for _, bad := range []string{"auth.example.com", "https://*", "https://*.example.com", "ftp://auth.example.com", "https://u:p@auth.example.com", "https://auth.example.com?x=1", "https:///path", "https://auth.example.com;script-src",
		"https://auth.example.org#f", "https://auth.example.org#", "https://auth.example.org?", "https://auth.example.org/?", "https://auth.*.example.com",
		"https://auth.example.org:99999", "https://auth.example.org:0", "https://auth.example.org:65536", "https://auth.example.org/auth", "https://auth.example.org/a/"} {
		setValid(t)
		t.Setenv("AUTH_PUBLIC_URL", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "AUTH_PUBLIC_URL") {
			t.Errorf("AUTH_PUBLIC_URL=%q: err = %v", bad, err)
		}
	}
	for _, good := range []string{"https://auth.example.com", "http://127.0.0.1:8791", "https://Auth.Example.com/", "https://[::1]:8443", "https://auth.example.org:65535"} {
		setValid(t)
		t.Setenv("AUTH_PUBLIC_URL", good)
		if _, err := Load(); err != nil {
			t.Errorf("AUTH_PUBLIC_URL=%q: %v", good, err)
		}
	}
}

// A DATA_ENCRYPTION_KEY that is not hex is refused with a message naming the
// setting, and the message carries no character of the key: hex's own error
// would quote the offending one.
func TestDataEncryptionKeyNotHexQuotesNothing(t *testing.T) {
	for _, key := range []string{
		strings.Repeat("97", 31) + "9Z",      // an invalid character at the end
		"Z" + strings.Repeat("79", 31) + "7", // at the start
		strings.Repeat("9", 31) + "#" + strings.Repeat("7", 32),
		strings.Repeat("9", 63), // odd length
	} {
		setValid(t)
		t.Setenv("DATA_ENCRYPTION_KEY", key)
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "DATA_ENCRYPTION_KEY must be written in hex") {
			t.Fatalf("Load with a key that is not hex: %v, want the hex refusal", err)
		}
		if i := strings.IndexAny(err.Error(), key); i >= 0 {
			t.Errorf("the refusal %q quotes %q, a character of the key", err, err.Error()[i:i+1])
		}
	}
}

// Load and FillRateLimits give every rate limit the same default, and
// FillRateLimits keeps a limit that is set.
func TestRateLimitDefaultsWrittenOnce(t *testing.T) {
	setValid(t)
	loaded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var filled Config
	filled.RateLimitPerIP = RateLimit{Count: 7, Window: time.Minute}
	FillRateLimits(&filled)
	for i, r := range rateLimits(&filled) {
		want := *rateLimits(loaded)[i].limit
		if r.key == "RATELIMIT_PER_IP" {
			want = RateLimit{Count: 7, Window: time.Minute}
		}
		if *r.limit != want || r.limit.Count <= 0 || r.limit.Window <= 0 {
			t.Errorf("%s: filled %v, want %v", r.key, *r.limit, want)
		}
	}
	if loaded.RateLimitPerEmail != (RateLimit{5, 15 * time.Minute}) || loaded.RateLimitBreakGlassPerIP != (RateLimit{60, 5 * time.Minute}) {
		t.Errorf("defaults = %v, %v", loaded.RateLimitPerEmail, loaded.RateLimitBreakGlassPerIP)
	}
}

// TOTP_ISSUER is refused when it holds a character that would change the
// otpauth:// link (a second secret through & and =, or a split label through
// :). The default, DOMAIN, passes, and so does an ordinary name.
func TestTOTPIssuerRefusesLinkCharacters(t *testing.T) {
	setValid(t)
	t.Setenv("TOTP_ENABLED", "true")
	c, err := Load()
	if err != nil || c.TOTPIssuer != "example.com" {
		t.Fatalf("default issuer = %q, %v", c.TOTPIssuer, err)
	}
	t.Setenv("TOTP_ISSUER", "Example Hospital Anaesthesia")
	if _, err := Load(); err != nil {
		t.Errorf("an ordinary issuer: %v", err)
	}
	for _, bad := range []string{"a&secret=EVIL", "a=b", "a?b", "a#b", "Hospital:admin", "100%"} {
		t.Setenv("TOTP_ISSUER", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TOTP_ISSUER must not contain") {
			t.Errorf("TOTP_ISSUER=%q: %v, want a refusal", bad, err)
		}
	}
}

// The gateway does not start without DATA_ENCRYPTION_KEY, and the refusal
// says how to make one.
func TestDataEncryptionKeyRequired(t *testing.T) {
	setValid(t)
	t.Setenv("DATA_ENCRYPTION_KEY", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "DATA_ENCRYPTION_KEY is required") || !strings.Contains(err.Error(), "openssl rand -hex 32") {
		t.Fatalf("Load without DATA_ENCRYPTION_KEY = %v, want the refusal", err)
	}
}

// DATA_ENCRYPTION_KEY_PREVIOUS is optional. When it is set it must be 32
// bytes in hex and differ from DATA_ENCRYPTION_KEY, and a refusal never
// quotes either key. A member reader's token may not equal it.
func TestDataEncryptionKeyPrevious(t *testing.T) {
	setValid(t)
	const current = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	const previous = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", previous)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.DataEncryptionKeyPrevious) != 32 || c.DataEncryptionKeyPrevious[0] != 0xff {
		t.Errorf("DataEncryptionKeyPrevious = %x", c.DataEncryptionKeyPrevious)
	}
	for value, want := range map[string]string{
		current:              "DATA_ENCRYPTION_KEY_PREVIOUS is the same as DATA_ENCRYPTION_KEY",
		" " + current + "\n": "DATA_ENCRYPTION_KEY_PREVIOUS is the same as DATA_ENCRYPTION_KEY",
		"zz" + current[2:]:   "DATA_ENCRYPTION_KEY_PREVIOUS must be written in hex",
		current[:40]:         "DATA_ENCRYPTION_KEY_PREVIOUS: must decode to 32 bytes",
	} {
		t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", value)
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("DATA_ENCRYPTION_KEY_PREVIOUS=%q: %v, want %q", value, err, want)
			continue
		}
		if strings.Contains(err.Error(), current[:16]) || strings.Contains(err.Error(), "zz") {
			t.Errorf("the refusal quotes the key: %v", err)
		}
	}

	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", previous)
	captureLogs(t)
	t.Setenv("MEMBER_READER_TOKEN_DIGEST", previous)
	writeReadersFile(t, "digest\tstaff\n")
	c, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.UnusableMemberReaders) != 1 || c.UnusableMemberReaders[0].Problem != ProblemSecretToken {
		t.Errorf("a reader token equal to DATA_ENCRYPTION_KEY_PREVIOUS: unusable = %+v", c.UnusableMemberReaders)
	}
}

// AUTH_SIGNING_KEY is optional. When it is set, it must be 32 bytes in hex,
// and a refusal names the setting and the way to make a key without quoting
// any character of the value.
func TestSigningKey(t *testing.T) {
	setValid(t)
	t.Setenv("AUTH_SIGNING_KEY", "")
	t.Setenv("AUTH_SIGNING_KEYS_FILE", "")
	c, err := Load()
	if err != nil || c.SigningKey != nil || c.SigningKeysFile != "" {
		t.Fatalf("Load without a signing key = %v, %v", c, err)
	}
	seed := "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	t.Setenv("AUTH_SIGNING_KEY", " "+seed+"\n")
	t.Setenv("AUTH_SIGNING_KEYS_FILE", " /etc/vps-auth/signing-keys.pub ")
	if c, err = Load(); err != nil || len(c.SigningKey) != 32 || c.SigningKeysFile != "/etc/vps-auth/signing-keys.pub" {
		t.Fatalf("Load with a signing key = %v, %v", c, err)
	}
	for _, bad := range []string{seed[:62] + "zq", seed[:62], seed + "00", "G" + seed[1:]} {
		t.Setenv("AUTH_SIGNING_KEY", bad)
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "AUTH_SIGNING_KEY") || !strings.Contains(err.Error(), "-gen-signing-key") {
			t.Fatalf("Load with AUTH_SIGNING_KEY=%q: %v, want a refusal naming the setting", bad, err)
		}
		for i := 0; i+4 <= len(bad); i++ {
			if strings.Contains(err.Error(), bad[i:i+4]) {
				t.Errorf("the refusal %q quotes %q, part of the key", err, bad[i:i+4])
				break
			}
		}
	}
}

// LOG_DECISIONS is off unless it is all; any other value refuses the start
// rather than leave the operator thinking decisions are logged.
func TestLogDecisionsSetting(t *testing.T) {
	setValid(t)
	for v, want := range map[string]bool{"": false, "off": false, "all": true, " all ": true} {
		t.Setenv("LOG_DECISIONS", v)
		c, err := Load()
		if err != nil || c.LogDecisions != want {
			t.Errorf("LOG_DECISIONS=%q: %v, %v, want %v", v, c != nil && c.LogDecisions, err, want)
		}
	}
	for _, v := range []string{"true", "ALL", "deny"} {
		t.Setenv("LOG_DECISIONS", v)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "LOG_DECISIONS") {
			t.Errorf("LOG_DECISIONS=%q: %v, want a refusal", v, err)
		}
	}
}

// ACCESS_REVIEW_UNUSED is 180 days unless set, off turns removal off, and a
// value outside 30 to 365 days, or a notice longer than half the period,
// refuses the start.
func TestAccessReviewSettings(t *testing.T) {
	setValid(t)
	day := 24 * time.Hour
	for _, c := range []struct {
		unused, notice     string
		wantUnused, wantNo time.Duration
	}{
		{"", "", 180 * day, 14 * day},
		{"off", "", 0, 14 * day},
		{" 90 ", "7", 90 * day, 7 * day},
		{"365", "30", 365 * day, 30 * day},
		{"30", "15", 30 * day, 15 * day},
	} {
		t.Setenv("ACCESS_REVIEW_UNUSED", c.unused)
		t.Setenv("ACCESS_REVIEW_NOTICE", c.notice)
		cfg, err := Load()
		if err != nil || cfg.AccessReviewUnused != c.wantUnused || cfg.AccessReviewNotice != c.wantNo {
			t.Errorf("%q, %q: %v, %v, %v; want %v, %v", c.unused, c.notice, cfg != nil && err == nil, err, cfg, c.wantUnused, c.wantNo)
		}
	}
	for _, c := range [][2]string{{"29", ""}, {"366", ""}, {"180d", ""}, {"OFF", ""}, {"-1", ""}, {"", "0"}, {"", "two"}, {"30", "16"}} {
		t.Setenv("ACCESS_REVIEW_UNUSED", c[0])
		t.Setenv("ACCESS_REVIEW_NOTICE", c[1])
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "ACCESS_REVIEW_") {
			t.Errorf("%q, %q: %v, want a refusal naming the setting", c[0], c[1], err)
		}
	}
}

// GUARD_CONTRACT is warn when unset, in this release, and enforce is
// accepted. The guard contract never stops a start, so any other value is
// logged as an error and read as warn.
func TestGuardContractSetting(t *testing.T) {
	setValid(t)
	for v, want := range map[string]string{"": GuardContractWarn, "warn": GuardContractWarn, "enforce": GuardContractEnforce, " Enforce ": GuardContractEnforce} {
		t.Setenv("GUARD_CONTRACT", v)
		var logs []string
		c, err := LoadLogging(func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
		if err != nil || c.GuardContract != want || len(logs) != 0 {
			t.Errorf("GUARD_CONTRACT=%q: %v, logs %q, want %q", v, err, logs, want)
		}
	}
	for _, v := range []string{"on", "true", "refuse"} {
		t.Setenv("GUARD_CONTRACT", v)
		var logs []string
		c, err := LoadLogging(func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
		if err != nil || c.GuardContract != GuardContractWarn || len(logs) != 1 ||
			!strings.HasPrefix(logs[0], "ERROR guard contract: GUARD_CONTRACT is") {
			t.Errorf("GUARD_CONTRACT=%q: %v, logs %q; want warn and one ERROR line", v, err, logs)
		}
	}
}

// The GUARD_CONTRACT transition (security/defaults.md). enforce becomes the
// default in the release after every server's manifest declares a guard
// contract; warn stays available for one more release, and the setting is
// then removed. Both dates depend on platform work: the scaffold's renderer
// writing @contract, and each server's deploy running -check-config.
var (
	guardContractEnforceBy = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	guardContractRemoveBy  = time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
)

// A reminder: after 1 March 2027 this test fails while warn is still the
// default, and after 1 June 2027 it fails while the setting still exists.
// To make enforce the default, change the "" case in Load and
// TestGuardContractSetting, and the GUARD_CONTRACT rows of the README and
// security/defaults.md; check first that every server's -check-config
// prints no guard contract warning, and that the renderer writes @contract
// and every deploy runs -check-config; until then enforce stops nothing. To
// remove the setting, delete
// Config.GuardContract, its parsing, the two constants and these tests, and
// make server.CheckConfig always report a shortfall as an error. If a server
// is not ready, move the date and say why here.
func TestGuardContractTransitionReminder(t *testing.T) {
	setValid(t)
	t.Setenv("GUARD_CONTRACT", "")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if time.Now().After(guardContractEnforceBy) && c.GuardContract == GuardContractWarn {
		t.Error("GUARD_CONTRACT was to default to enforce after 1 March 2027. That depends on the platform work: the scaffold's renderer writing @contract, and every server's deploy running -check-config. If that is not done, move the date; see the comment on this test")
	}
	if time.Now().After(guardContractRemoveBy) {
		t.Error("GUARD_CONTRACT was to be removed after 1 June 2027; see the comment on this test")
	}
}
