// Package config loads and validates the auth service configuration from the
// environment. It fails fast on missing or nonsensical values so a
// misconfigured container never boots into a half-working state.
package config

import (
	"crypto/hmac"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// RateLimit is a parsed "count/window" rule (e.g. "5/15m").
type RateLimit struct {
	Count  int
	Window time.Duration
}

// DefaultOTPPoWBits is the proof of work's difficulty: 2^17 hashes on average,
// measured at about half a second in Chromium and WebKit on a laptop, and
// estimated at one to two seconds on a mid-range phone (see G60 in
// docs/security-assumptions.md).
const DefaultOTPPoWBits = 17

// RetiredSettings are the settings this release no longer reads, each with
// the warning the gateway logs at start while one is still set. A retired
// setting never stops the gateway starting. Each entry goes one release after
// it was added, once no server sets the setting.
var RetiredSettings = []struct{ Name, Warning string }{
	{"ALLOW_ADMIN_WITHOUT_TOTP", "ALLOW_ADMIN_WITHOUT_TOTP is no longer read, so remove it from the environment. The gateway starts only with TOTP_ENABLED=true while ADMIN_EMAILS names an administrator."},
	{"BREAKGLASS_REFUSED_GROUPS", "BREAKGLASS_REFUSED_GROUPS is no longer read, so remove it from the environment. A list is staff only when it holds an app role other than User."},
	{"RATELIMIT_PER_EMAIL_DAILY", "RATELIMIT_PER_EMAIL_DAILY is no longer read, so remove it from the environment. One address is sent at most 20 codes a day."},
	{"RATELIMIT_WRONG_CODES_PER_IP", "RATELIMIT_WRONG_CODES_PER_IP is no longer read, so remove it from the environment. One client address may enter 60 wrong codes in 15 minutes."},
	{"RATELIMIT_BREAKGLASS_PER_IP", "RATELIMIT_BREAKGLASS_PER_IP is no longer read, so remove it from the environment. One client address may scan 60 cards in 5 minutes."},
	{"OTP_MAX_DAILY_WRONG", "OTP_MAX_DAILY_WRONG is no longer read, so remove it from the environment. One address may have 20 wrong codes a day."},
	{"OTP_MAX_DAILY_WRONG_SITE", "OTP_MAX_DAILY_WRONG_SITE is no longer read, so remove it from the environment. All addresses together may have 200 wrong codes a day."},
	{"OTP_RESEND_COOLDOWN", "OTP_RESEND_COOLDOWN is no longer read, so remove it from the environment. A new code is sent at most once a minute."},
	{"OTP_POW_BITS", "OTP_POW_BITS is no longer read, so remove it from the environment. The proof of work needs 17 leading zero bits."},
	{"AUDIT_RETENTION", "AUDIT_RETENTION is no longer read, so remove it from the environment. The sign-in and app-access logs are kept for a year."},
	{"BREAKGLASS_REDIRECT", "BREAKGLASS_REDIRECT is no longer read, so remove it from the environment. A card with no destination of its own goes to DEFAULT_REDIRECT."},
	{"BREAKGLASS_NOTIFY_EMAILS", "BREAKGLASS_NOTIFY_EMAILS is no longer read, so remove it from the environment. Card use is sent to NTFY_URL, and is no longer emailed."},
	{"BREAKGLASS_WEBHOOK_URL", "BREAKGLASS_WEBHOOK_URL is no longer read, so remove it from the environment. The admin Settings page sets the webhook."},
	{"MEMBER_READERS", "MEMBER_READERS is no longer read, so remove it from the environment. An app reads group members only through MEMBER_READERS_FILE, once an administrator has approved each group."},
	{"MEMBERS_LISTEN_ADDR", "MEMBERS_LISTEN_ADDR is no longer read, so remove it from the environment. The members endpoint listens on auth-members:8081."},
	{"GROUP_FEED_ALERT_URL", "GROUP_FEED_ALERT_URL is no longer read, so remove it from the environment. Every alert for an operator goes to NTFY_URL."},
	{"GROUP_FEED_ALERT_TOKEN", "GROUP_FEED_ALERT_TOKEN is no longer read, so remove it from the environment. Alerts are published with NTFY_TOKEN."},
	{"GROUP_FEED_INTERVAL", "GROUP_FEED_INTERVAL is no longer read, so remove it from the environment. Group feeds are fetched every hour."},
}

// The budgets and limits below were settings that no server changed. Each
// is now fixed at the value that was its default.
const (
	// OTPMaxDailyWrong caps the wrong codes for one address in a day.
	OTPMaxDailyWrong = 20
	// OTPMaxDailyWrongSite is the day's budget of wrong codes for all
	// addresses together.
	OTPMaxDailyWrongSite = 200
	// OTPResendCooldown is how soon a new code may replace a live one.
	OTPResendCooldown = 60 * time.Second
	// AuditRetention is how long the sign-in and app-access logs are kept.
	AuditRetention = 365 * 24 * time.Hour
)

// rateLimit is one rate limit: its setting, where it is kept, and its
// default.
type rateLimit struct {
	key   string // empty for a limit that is fixed at its default
	limit *RateLimit
	def   RateLimit
}

// rateLimits lists every rate limit of c with its setting and its default,
// the one place a default is written. Load reads each setting, and
// FillRateLimits gives a limit left unset its default.
func rateLimits(c *Config) []rateLimit {
	return []rateLimit{
		{"RATELIMIT_PER_EMAIL", &c.RateLimitPerEmail, RateLimit{5, 15 * time.Minute}},
		// Per-IP limit on code requests. It is set generously enough not to
		// throttle many distinct users behind one shared egress IP (an
		// organisation's NAT); wrong codes have their own per-IP limit.
		{"RATELIMIT_PER_IP", &c.RateLimitPerIP, RateLimit{60, 15 * time.Minute}},
		{"RATELIMIT_SENDS_PER_IP", &c.RateLimitSendsPerIP, RateLimit{60, time.Hour}},
		{"RATELIMIT_PER_EMAIL_CEILING", &c.RateLimitPerEmailCeiling, RateLimit{12, time.Hour}},
		{"", &c.RateLimitPerEmailDaily, RateLimit{20, 24 * time.Hour}},
		{"", &c.RateLimitWrongCodesPerIP, RateLimit{60, 15 * time.Minute}},
		{"", &c.RateLimitBreakGlassPerIP, RateLimit{60, 5 * time.Minute}},
	}
}

// FillRateLimits gives every rate limit of c that is unset its default, so
// a configuration built other than by Load never has a limiter that refuses
// everything.
func FillRateLimits(c *Config) {
	for _, r := range rateLimits(c) {
		if r.limit.Count <= 0 || r.limit.Window <= 0 {
			*r.limit = r.def
		}
	}
}

// The values of GUARD_CONTRACT.
const (
	GuardContractWarn    = "warn"
	GuardContractEnforce = "enforce"
)

// Config holds every runtime setting. All fields are derived from environment
// variables documented in .env.example.
type Config struct {
	PublicURL       string
	Domain          string // bare server domain, e.g. example.com (from DOMAIN)
	BrandName       string // product/site name shown in the OTP email (defaults to Domain)
	LoginNotice     string // optional operator-set instruction line on the sign-in page (plain text, auto-escaped)
	OTPEmailSubject string // OTP email subject template; {code}/{brand} are substituted
	AdminEmails     []string
	DefaultRedirect string

	// RetiredSet names the retired settings (RetiredSettings) that are still
	// set. None is read: the gateway logs a warning for each at start and
	// otherwise ignores it.
	RetiredSet []string

	// AllowApexRedirect permits the bare server domain as a post-login
	// destination. Default off: on a subdomain-only deployment the apex
	// commonly has no TLS certificate, and sending a freshly signed-in user
	// there strands them on a browser security error. Enable when the apex is
	// a real site behind this gateway (e.g. a gated path on a landing page).
	AllowApexRedirect bool

	SessionSecret []byte
	CookieDomain  string
	// CookieDomainDefaulted is true when COOKIE_DOMAIN was unset and
	// CookieDomain is "." followed by DOMAIN, which the start log names.
	CookieDomainDefaulted bool
	CookieInsecure        bool // dev only: drop the Secure attribute (no TLS)

	// DisplayTimezone is an IANA name (e.g. "Australia/Melbourne") used to render
	// timestamps in the admin UI; empty means UTC. DisplayLocation is the parsed
	// form, resolved once at load (always non-nil).
	DisplayTimezone string

	// RouteAccessFile is the scaffold-rendered manifest of each site's access
	// rules ("host<TAB>kind<TAB>value", .generated/caddy/route-access.tsv).
	// When set, the admin overview shows a "who can reach what" table.
	RouteAccessFile string

	// AppRolesFile is the scaffold-rendered manifest of each app's roles
	// ("app<TAB>role<TAB>label<TAB>hosts" lines). A guard that names an app
	// (X-Auth-App) is decided by role assignments, and only against the apps
	// and roles listed here. It is required.
	AppRolesFile string

	// NetworkRanges are named networks a role can be given to, so a request
	// from inside one is admitted without signing in (NETWORK_RANGES, e.g.
	// "north=10.0.0.0/8,172.16.0.0/12;south=10.64.0.0/10"). The client address
	// is the one the gateway already trusts for rate limits, never a header
	// the client controls.
	NetworkRanges map[string][]netip.Prefix
	// NetworkNames are the networks' names as NETWORK_RANGES writes them,
	// by their lower-case names, for the admin pages ("North network").
	NetworkNames map[string]string

	// GroupFeeds are groups filled from endpoints (GROUP_FEEDS, with tokens in
	// GROUP_FEED_TOKEN_<GROUP>), fetched every FeedInterval. A failed fetch, an
	// empty list or a held change keeps the current members and alerts the
	// operators (NtfyURL), as does every change the gateway applies without an
	// administrator.
	GroupFeeds []GroupFeed
	// MemberReaders are the apps that may ask who is in a group
	// (MEMBER_READERS_FILE, tokens in MEMBER_READER_TOKEN_<APP>), each group
	// once an administrator has approved it, served on MembersListenAddr
	// (DefaultMembersListenAddr), a port Caddy never proxies.
	// UnusableMemberReaders are apps the file lists without a usable token,
	// whose reads are refused. MembersListenAddr is empty, and there is no
	// endpoint, when the file is not set or LISTEN_ADDR uses the same port.
	MemberReadersFile     string
	MemberReaders         []MemberReader
	UnusableMemberReaders []UnusableMemberReader
	MembersListenAddr     string
	// MembersAlias is the host name the gateway has on its members networks
	// (the host in DefaultMembersListenAddr). It is always set, and the
	// public listener refuses connections on its addresses even when
	// MembersListenAddr is empty. A members listener that cannot start is
	// logged and never stops the gateway.
	MembersAlias string
	// MembersReadersSet is true when MEMBER_READERS_FILE is set; a members
	// alias that does not resolve is then logged.
	MembersReadersSet bool
	// MemberReadersFileRead is true when MEMBER_READERS_FILE was read whole;
	// MemberReadersFilePairs are every app's groups in it, usable or not.
	// The gateway clears an approval at start-up only when the file was read
	// and its pair is not in the file.
	MemberReadersFileRead  bool
	MemberReadersFilePairs map[string][]string
	FeedInterval           time.Duration
	// FeedAutoApplyAfter, when set (GROUP_FEED_AUTO_APPLY_AFTER), applies a
	// held change on its own once the same change has been held this long,
	// unless an administrator chose to keep the current members. Zero keeps
	// every held change until an administrator accepts it.
	FeedAutoApplyAfter time.Duration
	// NtfyURL is the ntfy topic that receives every alert for an operator
	// (NTFY_URL), and NtfyToken the bearer token that publishes to it
	// (NTFY_TOKEN, optional). The standard build refuses to start without a
	// topic, so that an alert is never dropped for want of one.
	NtfyURL         string
	NtfyToken       string
	DisplayLocation *time.Location

	SessionTTL         time.Duration
	SessionRenew       time.Duration
	SessionRememberTTL time.Duration // "remember me" lifetime (>= SessionTTL)
	// SessionMaxAge is the longest a session lasts from sign-in, however
	// often it renews (SESSION_MAX_AGE). Default: the longer of
	// SESSION_REMEMBER_TTL and seven days.
	SessionMaxAge time.Duration

	// DataEncryptionKey (32 bytes, from DATA_ENCRYPTION_KEY in hex) seals the
	// secrets kept at rest. Required.
	DataEncryptionKey []byte
	// DataEncryptionKeyPrevious (DATA_ENCRYPTION_KEY_PREVIOUS) is set only
	// during a rotation of DataEncryptionKey: the key being replaced. At
	// start the gateway seals again with DataEncryptionKey every stored
	// secret that opens only with it (internal/server/key_rotation.go).
	DataEncryptionKeyPrevious []byte

	// SigningKey is the Ed25519 seed (32 bytes, from AUTH_SIGNING_KEY in
	// hex) that signs the identity assertion /verify returns in
	// Remote-Assertion. Optional: without it, no assertion is sent.
	SigningKey []byte
	// SigningKeysFile is the published public-key set (AUTH_SIGNING_KEYS_FILE,
	// signing-keys.pub in a server repo), one "kid x" line per key. Optional:
	// when it is set, the gateway refuses to start without SigningKey, or
	// unless its own key is in it.
	SigningKeysFile string
	// SigningKeyMLDSA87 is the ML-DSA-87 seed (32 bytes, from
	// AUTH_SIGNING_KEY_ML_DSA_87 in hex) that signs the second assertion,
	// Remote-Assertion-ML-DSA-87 (contract version 2). Optional: without
	// it, that header is sent empty and nothing is signed with ML-DSA.
	SigningKeyMLDSA87 []byte
	// SigningKeysFileMLDSA87 is the published ML-DSA-87 key file
	// (AUTH_SIGNING_KEYS_FILE_ML_DSA_87, signing-keys-ml-dsa-87.pub in a
	// server repo). The gateway refuses to sign with SigningKeyMLDSA87
	// unless this file is set and lists its key, and refuses the file
	// without the key.
	SigningKeysFileMLDSA87 string

	OTPTTL         time.Duration
	OTPLength      int
	OTPMaxAttempts int
	// OTPMaxTotalAttempts caps wrong guesses at one code across every source IP;
	// reaching it burns the code. Defaults to ten times OTPMaxAttempts.
	OTPMaxTotalAttempts int
	// OTPMaxDailyWrong caps the wrong codes counted for one address in a day,
	// across every code and every network (OTPMaxDailyWrong).
	// The two caps above reset with every new code; this one is kept in the
	// database and survives both a new code and a restart.
	OTPMaxDailyWrong int
	// OTPMaxDailyWrongSite is the day's budget of wrong codes for all
	// addresses together (OTPMaxDailyWrongSite). Once it is
	// spent, codes are checked and sent only for a request from a network in
	// NETWORK_RANGES or from a device that has signed in with the address in
	// the past 30 days, until the day ends, or for a request that carries a
	// proof of work (OTPPoWBits). Kept in the database.
	OTPMaxDailyWrongSite int
	// OTPPoWBits is the proof of work's difficulty while the site's budget
	// is spent (DefaultOTPPoWBits): the leading zero bits a solution's
	// SHA-256 must have. 0 turns the proof of work off, so that a new device
	// is refused outright while the site is paused.
	OTPPoWBits int
	// OTPResendCooldown suppresses re-minting a code while a live one is still
	// fresh: a /request within this window of the last send is a no-op (keeps the
	// existing code, sends no email). Must be 0 < cooldown < OTPTTL.
	OTPResendCooldown time.Duration

	EmailBackend string // smtp | resend | log
	EmailFrom    string
	SMTPHost     string
	SMTPPort     int
	SMTPUsername string
	SMTPPassword string
	ResendAPIKey string

	TOTPEnabled bool
	TOTPIssuer  string
	// TOTPSetupCode is the first-administrator setup code (TOTP_SETUP_CODE),
	// set by the owner. The gateway accepts it at the admin door only while
	// no administrator has an authenticator, and only once.
	TOTPSetupCode string

	// PasskeysEnabled offers passkey sign-in on phones, and on a computer
	// whose owner asks for one (PASSKEYS_ENABLED, off by default). It is the
	// only setting that puts a script on the sign-in pages, so a deployment
	// turns it on deliberately.
	PasskeysEnabled bool

	// Break-the-glass QR codes.
	BreakGlassSessionTTL     time.Duration
	BreakGlassWebhookTimeout time.Duration

	// RateLimitPerEmail caps the codes sent to one address from one client IP,
	// so a stranger elsewhere cannot spend the owner's own allowance.
	RateLimitPerEmail RateLimit
	// RateLimitPerEmailCeiling caps the codes sent to one address from all IPs
	// together, bounding how hard a distributed party can flood an inbox.
	RateLimitPerEmailCeiling RateLimit
	// RateLimitPerEmailDaily caps the same over a day, so that the hourly
	// ceiling cannot be spent again every hour by a guesser who is in no
	// hurry. An address signing in from its usual network passes both.
	RateLimitPerEmailDaily RateLimit
	// RateLimitPerIP caps code requests (/request) per client IP.
	RateLimitPerIP RateLimit
	// RateLimitSendsPerIP caps the code emails one client IP can cause, across
	// all addresses, bounding bounce-driven damage to the mail account.
	RateLimitSendsPerIP RateLimit
	// RateLimitWrongCodesPerIP caps WRONG email or authenticator codes per
	// client IP. A correct code costs nothing, so many people signing in
	// behind one organisation's NAT do not use it up.
	RateLimitWrongCodesPerIP RateLimit
	// RateLimitBreakGlassPerIP throttles break-glass QR scans per client IP. It is
	// deliberately separate from (and more generous than) RateLimitPerIP: the
	// 128-bit token — not this limit — is the brute-force boundary at /break, so
	// this is only an anti-abuse guard, and emergency access must not be throttled
	// when many staff scan from behind one shared egress IP (e.g. an organisation's NAT).
	RateLimitBreakGlassPerIP RateLimit

	// AuditRetention bounds how long login-attempt and app-access audit rows are
	// kept before opportunistic pruning. Zero disables pruning (keep forever).
	AuditRetention time.Duration

	// AccessReviewUnused is how long a role given to one person may go
	// unused before the gateway removes it (ACCESS_REVIEW_UNUSED, in days);
	// zero when the setting is off. AccessReviewNotice is how long before
	// the removal the person is emailed (ACCESS_REVIEW_NOTICE, in days).
	AccessReviewUnused time.Duration
	AccessReviewNotice time.Duration

	// LogDecisions writes one line to the process log for every /verify
	// decision (LOG_DECISIONS=all). It is off by default: at full load a
	// small server makes tens of thousands of decisions a second.
	LogDecisions bool

	// GuardContract is GUARD_CONTRACT: GuardContractWarn, the default in
	// this release, or GuardContractEnforce. Any other value is logged as an
	// error and read as warn. Under enforce, -check-config
	// reports a manifest that declares an older guard contract than the
	// gateway relies on as a problem, so a deploy that runs the check stops; under warn it
	// reports it as a warning. A start only logs it, under either.
	// Transitional: enforce becomes the default in a later release, and the
	// setting is then removed (security/defaults.md).
	GuardContract string

	SQLitePath string
	ListenAddr string

	// RestoreGuardDir is a directory the backups leave out, where the
	// gateway keeps its copy of the restore guard and the ledger of removals
	// (internal/restoreguard). Empty: a restore is detected only when the
	// restore runs -after-restore.
	RestoreGuardDir string

	// DemoDomain and DemoFrameOrigin are a demonstration build's DEMO_DOMAIN
	// and DEMO_FRAME_ORIGIN (build_demo.go); empty in the standard build,
	// which refuses both settings.
	DemoDomain      string
	DemoFrameOrigin string

	// The personas API of a demonstration build (build_demo.go): the one
	// address it listens on, the private network it answers, the hashes of
	// the bearer tokens it accepts (the current one, and the next during a
	// rotation), the role map, and a workspace's lifetime and number.
	// Empty in the standard build.
	DemoPersonasListen      string
	DemoPersonasSubnet      netip.Prefix
	DemoPersonasTokenHashes []string
	DemoPersonaRolesFile    string
	DemoWorkspaceMaxAge     time.Duration
	DemoMaxWorkspaces       int
	// DemoCaptureSMTP is the capture listener a demonstration build sends
	// its mail to: one IP and port on the Front desk's network.
	DemoCaptureSMTP string
}

// Load reads configuration from the environment and validates it. The
// problems it tolerates, such as a member reader without a usable token, are
// written to the log.
func Load() (*Config, error) {
	return LoadLogging(logPrintf)
}

// LoadLogging is Load with the tolerated problems passed to logf instead of
// the log, so that -check-config can list them.
func LoadLogging(logf func(string, ...any)) (*Config, error) {
	// Settings the build refuses by name come first, so that no other
	// setting's problem hides them (build_standard.go, build_demo.go).
	if err := refuseBuildSettings(os.Environ()); err != nil {
		return nil, err
	}
	c := &Config{
		PublicURL:       strings.TrimRight(getenv("AUTH_PUBLIC_URL", ""), "/"),
		Domain:          strings.ToLower(getenv("DOMAIN", "")),
		BrandName:       strings.TrimSpace(getenv("BRAND_NAME", "")),
		LoginNotice:     strings.TrimSpace(getenv("LOGIN_NOTICE", "")),
		OTPEmailSubject: strings.TrimSpace(getenv("OTP_EMAIL_SUBJECT", "")),
		AdminEmails:     splitLowerCSV(getenv("ADMIN_EMAILS", "")),
		DefaultRedirect: getenv("DEFAULT_REDIRECT", ""),
		SessionSecret:   []byte(getenv("SESSION_SECRET", "")),
		CookieDomain:    getenv("COOKIE_DOMAIN", ""),
		EmailBackend:    strings.ToLower(getenv("EMAIL_BACKEND", "log")),
		EmailFrom:       getenv("EMAIL_FROM", ""),
		SMTPHost:        getenv("SMTP_HOST", ""),
		SMTPUsername:    getenv("SMTP_USERNAME", ""),
		SMTPPassword:    getenv("SMTP_PASSWORD", ""),
		ResendAPIKey:    getenv("RESEND_API_KEY", ""),
		TOTPIssuer:      getenv("TOTP_ISSUER", ""),
		TOTPSetupCode:   strings.TrimSpace(getenv("TOTP_SETUP_CODE", "")),
		SQLitePath:      getenv("SQLITE_PATH", "/data/auth.db"),
		ListenAddr:      getenv("LISTEN_ADDR", ":8080"),
		RestoreGuardDir: strings.TrimSpace(getenv("RESTORE_GUARD_DIR", "")),
	}

	var err error
	if c.AllowApexRedirect, err = getbool("ALLOW_APEX_REDIRECT", false); err != nil {
		return nil, err
	}
	if c.CookieInsecure, err = getbool("COOKIE_INSECURE", false); err != nil {
		return nil, err
	}
	if c.TOTPEnabled, err = getbool("TOTP_ENABLED", false); err != nil {
		return nil, err
	}
	if c.PasskeysEnabled, err = getbool("PASSKEYS_ENABLED", false); err != nil {
		return nil, err
	}
	if c.SessionTTL, err = getdur("SESSION_TTL", time.Hour); err != nil {
		return nil, err
	}
	// Must stay below SESSION_TTL, or a session expires before it is ever
	// eligible for sliding renewal (which is also where policy revocation and
	// group recomputation happen).
	if c.SessionRenew, err = getdur("SESSION_RENEW_AFTER", 30*time.Minute); err != nil {
		return nil, err
	}
	if c.SessionRememberTTL, err = getdur("SESSION_REMEMBER_TTL", 24*time.Hour); err != nil {
		return nil, err
	}
	defaultMaxAge := 7 * 24 * time.Hour
	if c.SessionRememberTTL > defaultMaxAge {
		defaultMaxAge = c.SessionRememberTTL
	}
	if c.SessionMaxAge, err = getdur("SESSION_MAX_AGE", defaultMaxAge); err != nil {
		return nil, err
	}
	if c.BreakGlassSessionTTL, err = getdur("BREAKGLASS_SESSION_TTL", 8*time.Hour); err != nil {
		return nil, err
	}
	if c.BreakGlassWebhookTimeout, err = getdur("BREAKGLASS_WEBHOOK_TIMEOUT", 5*time.Second); err != nil {
		return nil, err
	}
	c.DisplayTimezone = strings.TrimSpace(getenv("DISPLAY_TIMEZONE", ""))
	for _, r := range RetiredSettings {
		if strings.TrimSpace(getenv(r.Name, "")) != "" {
			c.RetiredSet = append(c.RetiredSet, r.Name)
		}
	}
	c.RouteAccessFile = strings.TrimSpace(getenv("ROUTE_ACCESS_FILE", ""))
	c.AppRolesFile = strings.TrimSpace(getenv("APP_ROLES_FILE", ""))
	if c.NetworkRanges, err = ParseNetworkRanges(getenv("NETWORK_RANGES", "")); err != nil {
		return nil, err
	}
	c.NetworkNames = NetworkNamesAsWritten(getenv("NETWORK_RANGES", ""))
	c.DisplayLocation = time.UTC
	if c.DisplayTimezone != "" {
		loc, lerr := time.LoadLocation(c.DisplayTimezone)
		if lerr != nil {
			return nil, fmt.Errorf("DISPLAY_TIMEZONE %q is not a valid IANA timezone (e.g. Australia/Melbourne): %w", c.DisplayTimezone, lerr)
		}
		c.DisplayLocation = loc
	}
	if c.DataEncryptionKey, err = gethexkey("DATA_ENCRYPTION_KEY", "openssl rand -hex 32"); err != nil {
		return nil, err
	}
	if len(c.DataEncryptionKey) == 0 {
		return nil, fmt.Errorf("DATA_ENCRYPTION_KEY is required: set it to the output of openssl rand -hex 32. A gateway that ran without it seals its stored secrets again with it at the next start")
	}
	if c.DataEncryptionKeyPrevious, err = gethexkey("DATA_ENCRYPTION_KEY_PREVIOUS", "the DATA_ENCRYPTION_KEY being replaced"); err != nil {
		return nil, err
	}
	if len(c.DataEncryptionKeyPrevious) > 0 && hmac.Equal(c.DataEncryptionKeyPrevious, c.DataEncryptionKey) {
		return nil, fmt.Errorf("DATA_ENCRYPTION_KEY_PREVIOUS is the same as DATA_ENCRYPTION_KEY: during a rotation it holds the key being replaced, so set DATA_ENCRYPTION_KEY to a new key from openssl rand -hex 32, or remove DATA_ENCRYPTION_KEY_PREVIOUS")
	}
	if c.SigningKey, err = gethexkey("AUTH_SIGNING_KEY", "the gateway's -gen-signing-key flag"); err != nil {
		return nil, err
	}
	c.SigningKeysFile = strings.TrimSpace(getenv("AUTH_SIGNING_KEYS_FILE", ""))
	if c.SigningKeyMLDSA87, err = gethexkey("AUTH_SIGNING_KEY_ML_DSA_87", "the gateway's -gen-signing-key-ml-dsa-87 flag"); err != nil {
		return nil, err
	}
	c.SigningKeysFileMLDSA87 = strings.TrimSpace(getenv("AUTH_SIGNING_KEYS_FILE_ML_DSA_87", ""))
	if len(c.SigningKeyMLDSA87) > 0 && hmac.Equal(c.SigningKeyMLDSA87, c.SigningKey) {
		return nil, fmt.Errorf("AUTH_SIGNING_KEY_ML_DSA_87 is the same as AUTH_SIGNING_KEY: each algorithm needs its own key, so set AUTH_SIGNING_KEY_ML_DSA_87 to a new key from -gen-signing-key-ml-dsa-87")
	}
	if c.OTPTTL, err = getdur("OTP_TTL", 10*time.Minute); err != nil {
		return nil, err
	}
	if c.OTPLength, err = getint("OTP_LENGTH", 6); err != nil {
		return nil, err
	}
	if c.OTPMaxAttempts, err = getint("OTP_MAX_ATTEMPTS", 5); err != nil {
		return nil, err
	}
	if c.OTPMaxTotalAttempts, err = getint("OTP_MAX_TOTAL_ATTEMPTS", 10*c.OTPMaxAttempts); err != nil {
		return nil, err
	}
	c.OTPMaxDailyWrong, c.OTPMaxDailyWrongSite = OTPMaxDailyWrong, OTPMaxDailyWrongSite
	c.OTPPoWBits, c.OTPResendCooldown = DefaultOTPPoWBits, OTPResendCooldown
	if c.SMTPPort, err = getint("SMTP_PORT", 587); err != nil {
		return nil, err
	}
	for _, r := range rateLimits(c) {
		if r.key == "" {
			*r.limit = r.def
		} else if *r.limit, err = getrate(r.key, r.def); err != nil {
			return nil, err
		}
	}
	c.AuditRetention = AuditRetention
	if c.AccessReviewUnused, c.AccessReviewNotice, err = accessReview(getenv("ACCESS_REVIEW_UNUSED", ""), getenv("ACCESS_REVIEW_NOTICE", "")); err != nil {
		return nil, err
	}
	switch v := strings.ToLower(strings.TrimSpace(getenv("GUARD_CONTRACT", ""))); v {
	case "", GuardContractWarn:
		c.GuardContract = GuardContractWarn
	case GuardContractEnforce:
		c.GuardContract = GuardContractEnforce
	default:
		// The guard contract never stops a start, so a value the gateway
		// does not know is logged and read as warn.
		logf("ERROR guard contract: GUARD_CONTRACT is %q, which is neither warn nor enforce; the gateway uses warn", v)
		c.GuardContract = GuardContractWarn
	}
	switch v := strings.TrimSpace(getenv("LOG_DECISIONS", "")); v {
	case "", "off":
	case "all":
		c.LogDecisions = true
	default:
		return nil, fmt.Errorf("LOG_DECISIONS is %q: set it to all, to log every /verify decision, or leave it unset", v)
	}

	// Default the cookie domain to the server domain (host-shared across
	// subdomains). Operators should override COOKIE_DOMAIN when DOMAIN is
	// itself a subdomain to avoid over-scoping the session cookie.
	if c.CookieDomain == "" && c.Domain != "" {
		c.CookieDomain = "." + c.Domain
		c.CookieDomainDefaulted = true
	}

	// The OTP email's wordmark defaults to the server domain when no explicit
	// BRAND_NAME is set.
	if c.BrandName == "" {
		c.BrandName = c.Domain
	}

	// OTP subject defaults to the code-led form ("<code> is your sign-in code"),
	// which keeps the code visible in the inbox/notification preview and offered
	// to one-time-code autofill. A deployment can override it (e.g.
	// OTP_EMAIL_SUBJECT="Login - {brand}") — {code} and {brand} are substituted
	// at send time; a template with no {code} trades that inbox-preview
	// affordance for a branded subject.
	if c.OTPEmailSubject == "" {
		c.OTPEmailSubject = "{code} is your sign-in code"
	}

	if c.GroupFeeds, err = parseGroupFeeds(getenv("GROUP_FEEDS", ""), c.CookieInsecure); err != nil {
		return nil, err
	}
	for _, g := range strings.FieldsFunc(getenv("GROUP_FEED_ROTATING", ""), func(r rune) bool { return r == ',' || r == ' ' }) {
		found := false
		for i := range c.GroupFeeds {
			if c.GroupFeeds[i].Group == g {
				c.GroupFeeds[i].Rotating, found = true, true
			}
		}
		if !found {
			return nil, fmt.Errorf("GROUP_FEED_ROTATING names %q, which is not a group in GROUP_FEEDS", g)
		}
	}
	c.FeedInterval = DefaultFeedInterval
	if v := strings.TrimSpace(getenv("GROUP_FEED_AUTO_APPLY_AFTER", "")); v != "" {
		// At least an hour, so an administrator always has time to see the
		// alert and keep the current members.
		if c.FeedAutoApplyAfter, err = time.ParseDuration(v); err != nil || c.FeedAutoApplyAfter < time.Hour {
			return nil, fmt.Errorf("GROUP_FEED_AUTO_APPLY_AFTER must be a duration of at least 1h")
		}
	}
	c.NtfyURL = strings.TrimSpace(getenv("NTFY_URL", ""))
	if c.NtfyURL != "" {
		u, perr := url.Parse(c.NtfyURL)
		if perr != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !(c.CookieInsecure && u.Scheme == "http")) {
			return nil, fmt.Errorf("NTFY_URL must be an https URL")
		}
	}
	c.NtfyToken = strings.TrimSpace(getenv("NTFY_TOKEN", ""))
	if c.NtfyToken != "" && c.NtfyURL == "" {
		return nil, fmt.Errorf("NTFY_TOKEN is set but NTFY_URL is not")
	}
	if strings.ContainsAny(c.NtfyToken, " \t\r\n") {
		return nil, fmt.Errorf("NTFY_TOKEN must not contain whitespace")
	}

	// The member readers come after every other secret is known, so that no
	// reader's token can be one of them.
	c.MemberReadersFile = strings.TrimSpace(getenv("MEMBER_READERS_FILE", ""))
	fileGroups, fileOrder, fileRead := readMemberReadersFile(c.MemberReadersFile, logf)
	c.MemberReadersFileRead, c.MemberReadersFilePairs = fileRead, fileGroups
	c.MemberReaders, c.UnusableMemberReaders = fileMemberReaders(fileGroups, fileOrder, c.secrets(), logf)
	c.membersListen(logf)

	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// The access review's defaults and bounds, in days.
const (
	DefaultAccessReviewUnused = 180
	DefaultAccessReviewNotice = 14
	minAccessReviewUnused     = 30
	// maxAccessReviewUnused is a year; the review keeps its records of use
	// for longer than the period and the notice together.
	maxAccessReviewUnused = 365
)

// accessReview reads ACCESS_REVIEW_UNUSED and ACCESS_REVIEW_NOTICE, each a
// whole number of days. The first may also be off, which turns removal off.
// The notice must come at least a day before the removal and leave at least
// as long again of recorded use before it.
func accessReview(unusedV, noticeV string) (unused, notice time.Duration, err error) {
	day := 24 * time.Hour
	unusedV, noticeV = strings.TrimSpace(unusedV), strings.TrimSpace(noticeV)
	u, n := DefaultAccessReviewUnused, DefaultAccessReviewNotice
	switch unusedV {
	case "":
	case "off":
		u = 0
	default:
		if u, err = strconv.Atoi(unusedV); err != nil || u < minAccessReviewUnused || u > maxAccessReviewUnused {
			return 0, 0, fmt.Errorf("ACCESS_REVIEW_UNUSED is %q: set it to a number of days from %d to %d, or to off", unusedV, minAccessReviewUnused, maxAccessReviewUnused)
		}
	}
	if noticeV != "" {
		if n, err = strconv.Atoi(noticeV); err != nil || n < 1 {
			return 0, 0, fmt.Errorf("ACCESS_REVIEW_NOTICE is %q: set it to a number of days, at least 1", noticeV)
		}
	}
	if u > 0 && n*2 > u {
		return 0, 0, fmt.Errorf("ACCESS_REVIEW_NOTICE is %d days, more than half of ACCESS_REVIEW_UNUSED (%d days): shorten the notice or lengthen the period", n, u)
	}
	return time.Duration(u) * day, time.Duration(n) * day, nil
}
