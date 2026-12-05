package config

import (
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
	t.Setenv("EMAIL_BACKEND", "log")
	// The log backend is dev-only (it writes OTP codes to the process log) and
	// is gated behind the insecure-cookie dev flag; a minimal *valid* config
	// using it must therefore also be in dev mode.
	t.Setenv("COOKIE_INSECURE", "true")
	// These tests are not about the admin second step, which is off by
	// default; TestAdminsWithoutTOTPAreRefused is.
	t.Setenv("ALLOW_ADMIN_WITHOUT_TOTP", "true")
}

// Administrators with TOTP off would open the admin pages with an emailed
// code alone, so the gateway refuses to start that way unless the operator
// opts in by name, and the refusal says why.
func TestAdminsWithoutTOTPAreRefused(t *testing.T) {
	setValid(t)
	t.Setenv("ALLOW_ADMIN_WITHOUT_TOTP", "")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "emailed code alone would open the admin pages") || !strings.Contains(err.Error(), "ALLOW_ADMIN_WITHOUT_TOTP=true") {
		t.Fatalf("Load with administrators and TOTP off: %v, want a refusal that says why", err)
	}
	t.Setenv("TOTP_ENABLED", "true")
	if _, err := Load(); err != nil {
		t.Errorf("Load with TOTP on: %v", err)
	}
	t.Setenv("TOTP_ENABLED", "false")
	t.Setenv("ALLOW_ADMIN_WITHOUT_TOTP", "true")
	c, err := Load()
	if err != nil || !c.AllowAdminWithoutTOTP {
		t.Errorf("Load with the opt-out: %v", err)
	}
	t.Setenv("ALLOW_ADMIN_WITHOUT_TOTP", "yes")
	if _, err := Load(); err == nil {
		t.Error("ALLOW_ADMIN_WITHOUT_TOTP=yes was accepted; a malformed opt-out must not be read as either value")
	}
}

// OTP_MAX_DAILY_WRONG_SITE defaults to 200 and must hold at least one
// address's whole day.
func TestSiteWrongCodeSetting(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil || c.OTPMaxDailyWrongSite != 200 {
		t.Fatalf("default OTP_MAX_DAILY_WRONG_SITE = %d, %v; want 200", c.OTPMaxDailyWrongSite, err)
	}
	for v, ok := range map[string]bool{"20": true, "1000": true, "19": false, "0": false, "x": false} {
		t.Setenv("OTP_MAX_DAILY_WRONG_SITE", v)
		if _, err := Load(); (err == nil) != ok {
			t.Errorf("OTP_MAX_DAILY_WRONG_SITE=%s: err=%v, want ok=%v", v, err, ok)
		}
	}
}

// OTP_POW_BITS defaults to DefaultOTPPoWBits, may be 0 to turn the proof
// of work off, and fits the challenge's one byte and the solver's 32 bits.
func TestPoWBitsSetting(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil || c.OTPPoWBits != DefaultOTPPoWBits {
		t.Fatalf("default OTP_POW_BITS = %d, %v; want %d", c.OTPPoWBits, err, DefaultOTPPoWBits)
	}
	for v, ok := range map[string]bool{"0": true, "1": true, "20": true, "32": true, "33": false, "-1": false, "x": false} {
		t.Setenv("OTP_POW_BITS", v)
		if _, err := Load(); (err == nil) != ok {
			t.Errorf("OTP_POW_BITS=%s: err=%v, want ok=%v", v, err, ok)
		}
	}
}

// OTP_MAX_DAILY_WRONG defaults to 20 and must leave room for one network's
// whole budget at a code.
func TestDailyWrongCodeSetting(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil || c.OTPMaxDailyWrong != 20 {
		t.Fatalf("default OTP_MAX_DAILY_WRONG = %d, %v; want 20", c.OTPMaxDailyWrong, err)
	}
	for v, ok := range map[string]bool{"5": true, "100": true, "4": false, "0": false, "-1": false, "x": false} {
		t.Setenv("OTP_MAX_DAILY_WRONG", v)
		if _, err := Load(); (err == nil) != ok {
			t.Errorf("OTP_MAX_DAILY_WRONG=%s: err=%v, want ok=%v", v, err, ok)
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

func TestSessionDefaults(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.SessionTTL.Hours() != 2 || c.SessionRememberTTL.Hours() != 24 || c.SessionRenew.Hours() != 1 {
		t.Errorf("session defaults: TTL=%v Remember=%v Renew=%v", c.SessionTTL, c.SessionRememberTTL, c.SessionRenew)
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

func TestResendCooldownMustBeBelowTTL(t *testing.T) {
	setValid(t)
	t.Setenv("OTP_TTL", "5m")
	t.Setenv("OTP_RESEND_COOLDOWN", "5m") // >= TTL: the code expires before the resend unlocks
	if _, err := Load(); err == nil {
		t.Error("expected error when OTP_RESEND_COOLDOWN >= OTP_TTL")
	}
}

func TestResendCooldownMustBePositive(t *testing.T) {
	setValid(t)
	t.Setenv("OTP_RESEND_COOLDOWN", "0s") // disabling the guard is not allowed
	if _, err := Load(); err == nil {
		t.Error("expected error when OTP_RESEND_COOLDOWN <= 0")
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

func TestBreakGlassRateLimitDefaultAndOverride(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	// Default: its own generous rule, distinct from the login per-IP limit.
	if c.RateLimitBreakGlassPerIP.Count != 60 || c.RateLimitBreakGlassPerIP.Window != 5*time.Minute {
		t.Errorf("default RateLimitBreakGlassPerIP = %+v", c.RateLimitBreakGlassPerIP)
	}
	t.Setenv("RATELIMIT_BREAKGLASS_PER_IP", "120/10m")
	c, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.RateLimitBreakGlassPerIP.Count != 120 || c.RateLimitBreakGlassPerIP.Window != 10*time.Minute {
		t.Errorf("override RateLimitBreakGlassPerIP = %+v", c.RateLimitBreakGlassPerIP)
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
		t.Setenv(r.Name, "airdb_admin, planka-admins")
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
