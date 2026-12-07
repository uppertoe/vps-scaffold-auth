//go:build demo

package demo

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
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

// Under reports whether host is domain or a name under it, compared on a
// label boundary, so that evilbackbar.run is not under backbar.run.
func Under(host, domain string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// CheckFrameOrigin refuses a DEMO_FRAME_ORIGIN that is not exactly an https
// origin, with no port, path, query, fragment, user information or
// wildcard, whose host is under domain. The sign-in pages allow framing by
// this one origin and no other.
func CheckFrameOrigin(origin, domain string) error {
	bad := errors.New("DEMO_FRAME_ORIGIN must be an https origin, such as https://www." + domain + ", with no port, path or wildcard, under DEMO_DOMAIN")
	if strings.ContainsAny(origin, "*% \t\r\n") {
		return bad
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Port() != "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || strings.HasSuffix(origin, "/") {
		return bad
	}
	if u.Host != strings.ToLower(u.Host) || !Under(u.Host, domain) {
		return bad
	}
	return nil
}
