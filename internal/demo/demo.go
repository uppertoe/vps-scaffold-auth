//go:build demo

package demo

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Domains are the only domains a demonstration gateway may serve. backbar.run
// is the public demonstration's; demo.test, under the .test top-level domain
// that RFC 6761 reserves for testing, is for drill boxes and CI and can never
// be a real organisation's. Adding a domain is a reviewed change to this
// list, which TestDomainsAreExactlyTheList holds.
var Domains = []string{"backbar.run", "demo.test"}

// CheckDomain refuses a DEMO_DOMAIN that is not exactly one of Domains.
func CheckDomain(d string) error {
	for _, ok := range Domains {
		if d == ok {
			return nil
		}
	}
	return fmt.Errorf("DEMO_DOMAIN must be one of %s, the domains a demonstration gateway may serve", strings.Join(Domains, ", "))
}

// hostname is an LDH host name: labels of ASCII letters, digits and
// hyphens, each starting and ending with a letter or digit, joined by
// single dots, with no trailing dot. Nothing that could end a source in a
// Content-Security-Policy (";", ",", "'", '"', a space) can pass.
var hostname = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

// ValidHost reports whether host is a lower-case LDH host name of at most
// 253 characters.
func ValidHost(host string) bool {
	return len(host) <= 253 && hostname.MatchString(host)
}

// Under reports whether host is a valid host name (ValidHost) that is
// domain or a name under it, compared on a label boundary, so that
// evilbackbar.run is not under backbar.run.
func Under(host, domain string) bool {
	if !ValidHost(host) {
		return false
	}
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// CheckFrameOrigin refuses a DEMO_FRAME_ORIGIN that is not exactly an https
// origin, with no port, path, query, fragment, user information or
// wildcard, whose host is under domain. The sign-in pages allow framing by
// this one origin and no other.
func CheckFrameOrigin(origin, domain string) error {
	bad := errors.New("DEMO_FRAME_ORIGIN must be an https origin, such as https://www." + domain + ", with no port, path or wildcard, under DEMO_DOMAIN")
	if strings.ContainsAny(origin, "*% \t\r\n?#;,'\"") {
		return bad
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Port() != "" ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || strings.HasSuffix(origin, "/") {
		return bad
	}
	// The whole origin must be exactly https:// and a valid host under the
	// domain, so that nothing else can reach frame-ancestors.
	if origin != "https://"+u.Host || !Under(u.Host, domain) {
		return bad
	}
	return nil
}

// CheckSameSite refuses a frame origin whose registrable domain (eTLD+1, by
// the public suffix list) differs from the sign-in host's: the two must be
// one site, so that the session cookie, SameSite=Lax, is sent in the frame.
func CheckSameSite(frameOrigin, authHost string) error {
	u, err := url.Parse(frameOrigin)
	if err != nil {
		return errors.New("DEMO_FRAME_ORIGIN must be an https origin")
	}
	a, err1 := publicsuffix.EffectiveTLDPlusOne(u.Hostname())
	b, err2 := publicsuffix.EffectiveTLDPlusOne(authHost)
	if err1 != nil || err2 != nil || a != b {
		return errors.New("DEMO_FRAME_ORIGIN must be on the same site as AUTH_PUBLIC_URL: their registrable domains must be the same")
	}
	return nil
}
