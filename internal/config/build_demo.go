//go:build demo

// The demonstration build's own checks. A demonstration gateway serves only
// a domain the demonstration owns (demo.Domains), sends mail only through
// the capture transport, and has no administrators, no networks, no member
// readers, no group feeds, no break-glass cards and no seeding, so it
// refuses each of their settings by name. The standard build has its own
// (build_standard.go).

package config

import (
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/uppertoe/vps-scaffold-auth/internal/demo"
)

// Build names the build: "demo" here, "standard" in the standard build.
const Build = "demo"

// demoRefused are the settings a demonstration gateway refuses, by exact
// name, and demoRefusedPrefixes by the start of the name. Each is a power a
// public demonstration must not have: an administrator, real mail, a
// network that admits without a session, a member reader or a feed that
// reads or writes membership, a break-glass card, seeding, or cookies
// without Secure.
var (
	demoRefused = []string{
		"ADMIN_EMAILS", "ALLOW_ADMIN_WITHOUT_TOTP",
		"SEED_ALLOW", "COOKIE_INSECURE", "NETWORK_RANGES",
		"MEMBER_READERS_FILE", "GROUP_FEEDS", "EMAIL_FROM", "EMAIL_PREVIEW_DIR",
	}
	demoRefusedPrefixes = []string{
		"SMTP_", "RESEND_", "MEMBER_READER_TOKEN_", "GROUP_FEED_", "BREAKGLASS_", "TOTP_",
	}
)

// refuseBuildSettings refuses, by name and never by value, every setting in
// demoRefused or under demoRefusedPrefixes that is present at all, even
// empty, and requires DEMO_MODE=on.
func refuseBuildSettings(environ []string) error {
	var names []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		refused := false
		for _, r := range demoRefused {
			refused = refused || name == r
		}
		for _, p := range demoRefusedPrefixes {
			refused = refused || strings.HasPrefix(name, p)
		}
		if refused {
			names = append(names, name)
		}
	}
	if len(names) > 0 {
		sort.Strings(names)
		return fmt.Errorf("%s: this is the demonstration build of the gateway, which has no administrators, no real mail, no networks, no member readers, no group feeds and no break-glass cards, so it refuses these settings. Remove them from the environment, or run the standard image",
			strings.Join(names, ", "))
	}
	if v, _ := os.LookupEnv("DEMO_MODE"); v != "on" {
		return fmt.Errorf("DEMO_MODE must be on: this is the demonstration build of the gateway, which starts only on a demonstration server")
	}
	return nil
}

// checkBuild makes the demonstration build's checks: the domain, the public
// URL, the cookie domain, the one origin allowed to frame the sign-in
// pages, and the capture transport.
func (c *Config) checkBuild() error {
	c.DemoDomain = strings.TrimSpace(os.Getenv("DEMO_DOMAIN"))
	if err := demo.CheckDomain(c.DemoDomain); err != nil {
		return err
	}
	if !demo.Under(c.Domain, c.DemoDomain) {
		return fmt.Errorf("DOMAIN must be DEMO_DOMAIN or a name under it")
	}
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Scheme != "https" || !demo.Under(u.Hostname(), c.DemoDomain) {
		return fmt.Errorf("AUTH_PUBLIC_URL must be an https URL whose host is DEMO_DOMAIN or a name under it")
	}
	if cd := strings.TrimPrefix(strings.ToLower(c.CookieDomain), "."); cd != "" && !demo.Under(cd, c.DemoDomain) {
		return fmt.Errorf("COOKIE_DOMAIN must be DEMO_DOMAIN or a name under it")
	}
	if c.DefaultRedirect != "" {
		r, err := url.Parse(c.DefaultRedirect)
		if err != nil || r.Scheme != "https" || r.User != nil || r.Port() != "" || !demo.Under(r.Host, c.DemoDomain) {
			return fmt.Errorf("DEFAULT_REDIRECT must be an https URL whose host is DEMO_DOMAIN or a name under it")
		}
	}
	c.DemoFrameOrigin = strings.TrimSpace(os.Getenv("DEMO_FRAME_ORIGIN"))
	if err := demo.CheckFrameOrigin(c.DemoFrameOrigin, c.DemoDomain); err != nil {
		return err
	}
	if c.EmailBackend != "capture" {
		return fmt.Errorf("EMAIL_BACKEND must be capture: a demonstration gateway sends mail only to its capture mailbox")
	}
	return nil
}
