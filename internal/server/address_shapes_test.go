// Address shapes: regression-mining register CRM-018
// (vps-base-template docs/assurance/regression-mining/CRM-018.yaml). The
// upstream faults were email-domain checks fooled by addresses with more
// than one @ (oauth2-proxy CVE-2026-40574), and limits kept apart for two
// spellings of one login (Authelia CVE-2025-24806). Every check that
// depends on an address must read one canonical address and one domain.

package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

// The sign-in page refuses an address that is not a plain mailbox at a
// domain name: no code and no decoy is made for it, and the page asks for
// a valid address. The page accepts only what the admin pages accept
// (plainAddress), so every subject a sign-in makes is one an administrator
// can look up, sign out and take roles from.
func TestSignInRefusesAddressShapes(t *testing.T) {
	standardOnly(t) // the demo build serves no /request
	cases := []struct {
		addr string
	}{
		{`user@[127.0.0.1]`},
		{`user@[IPv6:::1]`},
		{`"user"@example.com`},
		{`"user@evil.example"@example.com`},
		{`user@evil.example@example.com`},
		{`user@example.com@evil.example`},
		{`User <user@example.com>`},
		{`<user@example.com>`},
		{`user@example.com (staff)`},
		{`user(staff)@example.com`},
		{`user@example.com.`},
		{`user@.example.com`},
		{`user@example..com`},
		{`user@`},
		{`@example.com`},
		{"user@example.com\r\nBcc: x@evil.example"},
		// Spellings the admin pages cannot name (plainAddress): each would be
		// a subject that no administrator could look up or sign out by
		// address, with a send limit of its own, and some read as another
		// address in an app.
		{"us\u200ber@example.com"},
		{"user@exam\u200bple.com"},
		{"\ufeffuser@example.com"},
		{"user\u00a0@example.com"},
		{"user@\uff45xample.com"},
		{"user@e\u0301xample.com"},
		{"user@\u00e9xample.com"},
		{"user@exam\u0440le.com"},
		{"a\u202e@example.com"},
		{"user@example"},
	}
	for _, c := range cases {
		t.Run(c.addr, func(t *testing.T) {
			srv, sender := testServer(t)
			cl := newClient(t, srv.Handler())
			sender.reset()
			rec := cl.postForm("/request", url.Values{"email": {c.addr}})
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "valid email address") {
				t.Errorf("/request with %q = %d, want the address refused (400):\n%.300s", c.addr, rec.Code, rec.Body.String())
			}
			if n := sentCount(sender); n != 0 {
				t.Errorf("%d message(s) sent for %q", n, c.addr)
			}
		})
	}
}

// A look-alike of a staff domain, or a staff domain inside a longer one, is
// not that domain: the address is answered as a decoy, and no code is sent.
func TestLookAlikeDomainsAreNotStaff(t *testing.T) {
	standardOnly(t) // the demo build serves no /request
	for _, addr := range []string{
		"user@examрle.com", // a Cyrillic er for the p
		"user@example.com.evil.example",
		"user@evil-example.com",
		"user@sub.example.com.evil.example",
	} {
		t.Run(addr, func(t *testing.T) {
			srv, sender := testServer(t)
			cl := newClient(t, srv.Handler())
			sender.reset()
			cl.postForm("/request", url.Values{"email": {addr}})
			if n := sentCount(sender); n != 0 {
				t.Errorf("a code was sent to %q as if it were at example.com", addr)
			}
		})
	}
}

// Two spellings of one address share one send limit, both the limit for
// an address on one network and the address's ceiling across networks:
// case and surrounding space are folded before either key is made.
func TestSpellingsShareTheSendLimits(t *testing.T) {
	standardOnly(t) // the demo build serves no /request
	spellings := []string{"USER@EXAMPLE.COM", " User@Example.com ", "user@EXAMPLE.com"}
	for _, lim := range []struct {
		name   string
		adjust func(*config.Config)
		ip     func(i int) string
	}{
		{"per address and network", func(c *config.Config) {
			c.RateLimitPerEmail = config.RateLimit{Count: 1, Window: time.Hour}
		}, func(int) string { return "198.51.100.1" }},
		{"per address across networks", func(c *config.Config) {
			c.RateLimitPerEmailCeiling = config.RateLimit{Count: 1, Window: time.Hour}
		}, func(i int) string { return "198.51.100." + string(rune('2'+i)) }},
	} {
		t.Run(lim.name, func(t *testing.T) {
			srv, sender := testServerWith(t, func(c *config.Config) {
				lim.adjust(c)
				c.OTPResendCooldown = time.Second
			})
			clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
			srv.now = func() time.Time { return clock }
			sender.reset()
			newClient(t, srv.Handler()).postWith("/request", url.Values{"email": {"user@example.com"}}, fromIP(lim.ip(-1)))
			if n := sentCount(sender); n != 1 {
				t.Fatalf("the first spelling: %d codes sent, want 1", n)
			}
			for i, spelling := range spellings {
				clock = clock.Add(2 * time.Second)
				srv.now = func() time.Time { return clock }
				newClient(t, srv.Handler()).postWith("/request", url.Values{"email": {spelling}}, fromIP(lim.ip(i)))
				if n := sentCount(sender); n != 0 {
					t.Errorf("spelling %d (%q) was sent a code past the limit of one", i, spelling)
				}
			}
		})
	}
}

// Two spellings of one address share one daily cap on wrong codes.
func TestSpellingsShareTheDailyWrongCodeCap(t *testing.T) {
	standardOnly(t)                     // the demo build serves no /request
	srv, _, tick := dailyWrongServer(t) // a cap of four wrong codes a day
	for _, spelling := range []string{"user@example.com", "USER@example.com", "User@Example.Com", " user@example.com"} {
		tick(2 * time.Second)
		c := newClient(t, srv.Handler())
		c.postWith("/request", url.Values{"email": {spelling}}, fromIP("198.51.100.1"))
		c.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP("198.51.100.1"))
	}
	n, err := srv.store.WrongCodesToday(t.Context(), "user@example.com", srv.codeDay(srv.now()))
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Fatalf("wrong codes counted for the canonical address = %d, want 4 (every spelling counted once against it)", n)
	}
	if !srv.dailyWrongReached(t.Context(), "user@example.com", srv.now()) {
		t.Error("four wrong codes under four spellings did not reach the daily cap of four")
	}
}
