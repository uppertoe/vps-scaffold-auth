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
	"net"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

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
	// The Front desk and the sign-in pages must be one site, so that the
	// session cookie (SameSite=Lax) is sent inside the Front desk's frame
	// without any third-party exception: the registrable domains, by the
	// public suffix list, must be equal.
	if err := demo.CheckSameSite(c.DemoFrameOrigin, u.Hostname()); err != nil {
		return err
	}
	if c.EmailBackend != "capture" {
		return fmt.Errorf("EMAIL_BACKEND must be capture: a demonstration gateway sends mail only to its capture mailbox")
	}
	return c.checkPersonasAPI()
}

// The bounds of a workspace's lifetime and of the number of live
// workspaces.
const (
	defaultWorkspaceMaxAge = 2 * time.Hour
	maxWorkspaceMaxAge     = 24 * time.Hour
	defaultMaxWorkspaces   = 30
	maxMaxWorkspaces       = 100
)

// checkPersonasAPI reads the personas API's settings. The listener must
// name one address on the private network shared with the Front desk, never
// a wildcard: the gateway's container is on Caddy's network too, and a
// wildcard would answer there. The network is given, and every request
// must come from inside it.
func (c *Config) checkPersonasAPI() error {
	c.DemoPersonasListen = strings.TrimSpace(os.Getenv("DEMO_PERSONAS_LISTEN"))
	host, port, err := net.SplitHostPort(c.DemoPersonasListen)
	addr, aerr := netip.ParseAddr(host)
	pn, perr := strconv.Atoi(port)
	// A 4-in-6 address (::ffff:a.b.c.d) is refused outright, so that a
	// mapped wildcard such as ::ffff:0.0.0.0 cannot pass as a specific
	// address, and a zone is refused as it names an interface, not an
	// address.
	if err != nil || aerr != nil || perr != nil || pn < 1 || pn > 65535 || addr.IsUnspecified() || addr.Is4In6() || addr.Zone() != "" {
		return fmt.Errorf("DEMO_PERSONAS_LISTEN must be one IP address and a port on the network shared with the Front desk, such as 172.30.0.2:8082, never 0.0.0.0, :: or an empty host")
	}
	subnet, err := netip.ParsePrefix(strings.TrimSpace(os.Getenv("DEMO_PERSONAS_SUBNET")))
	if err != nil || subnet != subnet.Masked() || subnet.Addr().Is4In6() || !addr.IsPrivate() || !subnet.Addr().IsPrivate() || !subnet.Contains(addr) || subnet.Bits() < 8 {
		return fmt.Errorf("DEMO_PERSONAS_SUBNET must be the private network shared with the Front desk, in CIDR form such as 172.30.0.0/24, holding the address of DEMO_PERSONAS_LISTEN")
	}
	c.DemoPersonasSubnet = subnet
	c.DemoPersonasTokenHashes = nil
	for _, k := range []string{"DEMO_PERSONAS_TOKEN_HASH", "DEMO_PERSONAS_TOKEN_HASH_NEXT"} {
		v := strings.TrimSpace(os.Getenv(k))
		if v == "" && k == "DEMO_PERSONAS_TOKEN_HASH_NEXT" {
			continue
		}
		if _, err := demo.ParseTokenHash(v); err != nil {
			return fmt.Errorf("%s %v; make the token with openssl rand -hex 32 and its hash with sha256sum", k, err)
		}
		c.DemoPersonasTokenHashes = append(c.DemoPersonasTokenHashes, v)
	}
	if len(c.DemoPersonasTokenHashes) == 2 && c.DemoPersonasTokenHashes[0] == c.DemoPersonasTokenHashes[1] {
		return fmt.Errorf("DEMO_PERSONAS_TOKEN_HASH_NEXT is the same as DEMO_PERSONAS_TOKEN_HASH")
	}
	c.DemoPersonaRolesFile = strings.TrimSpace(os.Getenv("DEMO_PERSONA_ROLES_FILE"))
	if c.DemoPersonaRolesFile == "" {
		return fmt.Errorf("DEMO_PERSONA_ROLES_FILE must name the file of the roles each persona is given")
	}
	c.DemoWorkspaceMaxAge = defaultWorkspaceMaxAge
	if v := strings.TrimSpace(os.Getenv("DEMO_WORKSPACE_MAX_AGE")); v != "" {
		if c.DemoWorkspaceMaxAge, err = time.ParseDuration(v); err != nil || c.DemoWorkspaceMaxAge < time.Minute || c.DemoWorkspaceMaxAge > maxWorkspaceMaxAge {
			return fmt.Errorf("DEMO_WORKSPACE_MAX_AGE must be a duration from 1m to %s", maxWorkspaceMaxAge)
		}
	}
	c.DemoCaptureSMTP = strings.TrimSpace(os.Getenv("DEMO_CAPTURE_SMTP"))
	if ch, cp, err := net.SplitHostPort(c.DemoCaptureSMTP); err != nil {
		return fmt.Errorf("DEMO_CAPTURE_SMTP must be the capture listener's IP address and port on the Front desk's network, such as 172.30.0.3:2525")
	} else if ca, err := netip.ParseAddr(ch); err != nil || ca.Is4In6() || ca.Zone() != "" || !subnet.Contains(ca) || cp == "" {
		return fmt.Errorf("DEMO_CAPTURE_SMTP must be the capture listener's IP address and port on the Front desk's network, such as 172.30.0.3:2525")
	} else if n, err := strconv.Atoi(cp); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("DEMO_CAPTURE_SMTP must be the capture listener's IP address and port on the Front desk's network, such as 172.30.0.3:2525")
	}
	c.DemoMaxWorkspaces = defaultMaxWorkspaces
	if v := strings.TrimSpace(os.Getenv("DEMO_MAX_WORKSPACES")); v != "" {
		if c.DemoMaxWorkspaces, err = strconv.Atoi(v); err != nil || c.DemoMaxWorkspaces < 1 || c.DemoMaxWorkspaces > maxMaxWorkspaces {
			return fmt.Errorf("DEMO_MAX_WORKSPACES must be a whole number from 1 to %d", maxMaxWorkspaces)
		}
	}
	return nil
}
