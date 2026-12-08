package server

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/ratelimit"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Addresses for the per-client limits: two in one IPv6 /64, one in another
// /64, two IPv4 addresses, and the first IPv4 address written as an
// IPv4-mapped IPv6 address.
const (
	v6a       = "2001:db8:1:2::1"
	v6aOther  = "2001:db8:1:2:abcd:ef01:2345:6789"
	v6b       = "2001:db8:1:3::1"
	v4a       = "203.0.113.7"
	v4b       = "203.0.113.8"
	v4aMapped = "::ffff:203.0.113.7"
)

func TestLimitKey(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{v4a, v4a},
		{v4aMapped, v4a},
		{v6a, "2001:db8:1:2::/64"},
		{v6aOther, "2001:db8:1:2::/64"},
		{v6b, "2001:db8:1:3::/64"},
		{"fe80::1%eth0", "fe80::/64"},
		{"not an address", "not an address"},
	} {
		if got := limitKey(c.in); got != c.want {
			t.Errorf("limitKey(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// postFrom posts form to path as the client at ip, as Caddy would forward
// it, with cookies.
func postFrom(h http.Handler, path, ip string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", ip)
	req.RemoteAddr = "10.0.0.1:1234"
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// wantBuckets checks, for a limit of one, which clients share an allowance:
// fresh starts a new gateway and returns try, which reports whether a
// request from ip was refused. Two addresses in one IPv6 /64 share one, as
// do an IPv4 address and its IPv4-mapped form; two /64s, or two IPv4
// addresses, do not.
func wantBuckets(t *testing.T, what string, fresh func() func(ip string) bool) {
	t.Helper()
	for _, c := range []struct {
		first, second string
		shared        bool
	}{
		{v6a, v6aOther, true},
		{v6a, v6b, false},
		{v4a, v4b, false},
		{v4a, v4aMapped, true},
	} {
		try := fresh()
		if try(c.first) {
			t.Fatalf("%s: the first request from %s was refused", what, c.first)
		}
		if got := try(c.second); got != c.shared {
			t.Errorf("%s: after %s, a request from %s refused = %v, want %v", what, c.first, c.second, got, c.shared)
		}
	}
}

// /request's per-client limit is one allowance for an IPv6 /64, and one for
// each IPv4 address.
func TestRequestLimitKeyedByPrefix(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	wantBuckets(t, "/request", func() func(string) bool {
		srv, _ := testServerWith(t, func(c *config.Config) {
			c.RateLimitPerIP = config.RateLimit{Count: 1, Window: time.Hour}
		})
		h := srv.Handler()
		return func(ip string) bool {
			return postFrom(h, "/request", ip, url.Values{"email": {"user@example.com"}}, nil).Code == http.StatusTooManyRequests
		}
	})
}

// codeState requests a code for addr from an address of its own and returns
// the sign-in state cookies.
func codeState(t *testing.T, h http.Handler, addr string) []*http.Cookie {
	t.Helper()
	rec := postFrom(h, "/request", "198.51.100.1", url.Values{"email": {addr}}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/request answered %d", rec.Code)
	}
	return rec.Result().Cookies()
}

// The per-client limit on wrong codes is one allowance for an IPv6 /64.
func TestWrongCodeLimitKeyedByPrefix(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	wantBuckets(t, "/verify-code", func() func(string) bool {
		srv, _ := testServerWith(t, func(c *config.Config) {
			c.RateLimitWrongCodesPerIP = config.RateLimit{Count: 1, Window: time.Hour}
			c.OTPMaxAttempts = 100
		})
		h := srv.Handler()
		cookies := codeState(t, h, "user@example.com")
		return func(ip string) bool {
			return postFrom(h, "/verify-code", ip, url.Values{"code": {"nope"}}, cookies).Code == http.StatusTooManyRequests
		}
	})
}

// The cap on wrong guesses at one code from one client is kept for an IPv6
// /64, so a host cannot reset it by picking new addresses in its own /64.
func TestCodeAttemptCapKeyedByPrefix(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	wantBuckets(t, "the attempt cap", func() func(string) bool {
		srv, _ := testServerWith(t, func(c *config.Config) {
			c.OTPMaxAttempts = 2 // the second wrong guess from one client reaches it
			c.OTPMaxTotalAttempts = 100
		})
		h := srv.Handler()
		cookies := codeState(t, h, "user@example.com")
		return func(ip string) bool {
			body := postFrom(h, "/verify-code", ip, url.Values{"code": {"nope"}}, cookies).Body.String()
			return strings.Contains(body, "entered incorrectly too many times")
		}
	})
}

// The send allowance per address and client, and the per-client send cap,
// are each one allowance for an IPv6 /64.
func TestSendLimitsKeyedByPrefix(t *testing.T) {
	ctx := context.Background()
	wantBuckets(t, "the per-client send cap", func() func(string) bool {
		srv, _ := testServerWith(t, func(c *config.Config) {
			c.RateLimitSendsPerIP = config.RateLimit{Count: 1, Window: time.Hour}
		})
		n := 0
		return func(ip string) bool {
			n++
			// A different address each time, so only the per-client cap is shared.
			return !srv.allowSend(ctx, []string{"a@example.com", "b@example.com"}[n-1], ip, srv.now())
		}
	})
	wantBuckets(t, "the send allowance per address and client", func() func(string) bool {
		srv, _ := testServerWith(t, func(c *config.Config) {
			c.RateLimitPerEmail = config.RateLimit{Count: 1, Window: time.Hour}
			c.RateLimitSendsPerIP = config.RateLimit{Count: 100, Window: time.Hour}
		})
		return func(ip string) bool {
			return !srv.allowSend(ctx, "a@example.com", ip, srv.now())
		}
	})
}

// Scanning a card's address is limited per client, one allowance for an IPv6
// /64.
func TestCardScanLimitKeyedByPrefix(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	wantBuckets(t, "a card scan", func() func(string) bool {
		srv, _ := testServerWith(t, func(c *config.Config) {
			c.RateLimitBreakGlassPerIP = config.RateLimit{Count: 1, Window: time.Hour}
		})
		h := srv.Handler()
		return func(ip string) bool {
			req := httptest.NewRequest(http.MethodGet, "/break/no-such-card", nil)
			req.Header.Set("X-Forwarded-For", ip)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec.Code == http.StatusTooManyRequests
		}
	})
}

// The members endpoint's limit on requests without a valid token is one
// allowance for an IPv6 /64 of the private network.
func TestMembersLimitKeyedByPrefix(t *testing.T) {
	srv, h := membersServer(t)
	srv.members.perIP = ratelimit.New(1, time.Hour)
	call := func(ip string) int {
		req := httptest.NewRequest(http.MethodGet, "/v1/groups/coordinators/members", nil)
		req.RemoteAddr = "[" + ip + "]:41000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := call("fd00:1:2:3::1"); got != http.StatusUnauthorized {
		t.Fatalf("the first request answered %d, want 401", got)
	}
	if got := call("fd00:1:2:3::2"); got != http.StatusTooManyRequests {
		t.Errorf("a second address in the same /64 answered %d, want 429", got)
	}
	if got := call("fd00:1:2:4::1"); got != http.StatusUnauthorized {
		t.Errorf("an address in another /64 answered %d, want 401", got)
	}
}

// The limits are keyed by the /64, but the sign-in record that the Audit page
// shows keeps the client's full address.
func TestAuditKeepsFullIPv6Address(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _ := testServer(t)
	h := srv.Handler()
	cookies := codeState(t, h, "user@example.com")
	postFrom(h, "/verify-code", v6aOther, url.Values{"code": {"nope"}}, cookies)
	events, err := srv.store.ListAuthEventsFiltered(context.Background(), store.AccessFilter{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Outcome == store.AuthOutcomeWrongCode {
			if e.ClientIP != v6aOther {
				t.Errorf("the wrong code is recorded from %q, want %q", e.ClientIP, v6aOther)
			}
			return
		}
	}
	t.Fatalf("no wrong code recorded: %+v", events)
}

// getFrom gets path as the client at ip, as Caddy would forward it.
func getFrom(h http.Handler, path, ip string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("X-Forwarded-For", ip)
	req.RemoteAddr = "10.0.0.1:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// Every other limit keyed by the client address shares one allowance for an
// IPv6 /64: "Send a new code", the invitation page and its send button, a
// card's sign-in and its activation, the card logo, and wrong passkey and
// authenticator attempts.
func TestOtherLimitsKeyedByPrefix(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	one := config.RateLimit{Count: 1, Window: time.Hour}
	server := func(adjust func(*config.Config)) (*Server, http.Handler) {
		srv, _ := testServerWith(t, adjust)
		return srv, srv.Handler()
	}
	perIP := func(c *config.Config) { c.RateLimitPerIP = one }
	perCard := func(c *config.Config) { c.RateLimitBreakGlassPerIP = one }
	perWrong := func(c *config.Config) { c.RateLimitWrongCodesPerIP = one }
	refused := func(rec *httptest.ResponseRecorder) bool { return rec.Code == http.StatusTooManyRequests }
	for _, c := range []struct {
		name  string
		fresh func() func(ip string) bool
	}{
		{"/resend-code", func() func(string) bool {
			_, h := server(perIP)
			cookies := codeState(t, h, "user@example.com")
			return func(ip string) bool { return refused(postFrom(h, "/resend-code", ip, url.Values{}, cookies)) }
		}},
		{"the invitation page", func() func(string) bool {
			_, h := server(perIP)
			return func(ip string) bool { return refused(getFrom(h, "/invite/no-such-invitation", ip)) }
		}},
		{"the invitation's send button", func() func(string) bool {
			_, h := server(perIP)
			return func(ip string) bool {
				return refused(postFrom(h, "/invite/send", ip, url.Values{"token": {"no-such-invitation"}}, nil))
			}
		}},
		{"a card's sign-in", func() func(string) bool {
			_, h := server(perCard)
			return func(ip string) bool {
				return refused(postFrom(h, "/break", ip, url.Values{"token": {"no-such-card"}}, nil))
			}
		}},
		{"a card's activation", func() func(string) bool {
			_, h := server(perCard)
			return func(ip string) bool { return refused(postFrom(h, "/break/activate", ip, url.Values{}, nil)) }
		}},
		{"the card logo", func() func(string) bool {
			_, h := server(perCard)
			return func(ip string) bool { return refused(getFrom(h, "/card-logo/1", ip)) }
		}},
		{"a passkey sign-in", func() func(string) bool {
			_, h := server(func(c *config.Config) { perWrong(c); c.PasskeysEnabled = true })
			return func(ip string) bool {
				return strings.Contains(postFrom(h, "/passkey/login", ip, url.Values{}, nil).Body.String(), "Too many attempts")
			}
		}},
		{"an authenticator code", func() func(string) bool {
			srv, _ := server(perWrong)
			return func(ip string) bool {
				r := httptest.NewRequest(http.MethodPost, "/totp", nil)
				r.Header.Set("X-Forwarded-For", ip)
				none := func() (totpKey, bool) { return totpKey{}, false }
				return srv.checkTOTPCode(r, "admin@example.com", "000000", none, nil, srv.now()) == codeBusy
			}
		}},
	} {
		wantBuckets(t, c.name, c.fresh)
	}
}

// A client may log only refusalLogPerClient refusals of a kind in a window,
// and an IPv6 /64 is one client.
func TestRefusalLogKeyedByPrefix(t *testing.T) {
	wantBuckets(t, "the refusal log", func() func(string) bool {
		srv, _ := testServer(t)
		return func(ip string) bool {
			before := srv.refusals.kinds[refusedOrigin]
			dropped := 0
			if before != nil {
				dropped = before.dropped
			}
			for i := 0; i < refusalLogPerClient; i++ {
				r := httptest.NewRequest(http.MethodPost, "/request", nil)
				r.Header.Set("X-Forwarded-For", ip)
				srv.logRefusal(refusedOrigin, r, "test")
			}
			return srv.refusals.kinds[refusedOrigin].dropped > dropped
		}
	})
}

// A refund goes back to the allowance it was taken from: a send refused by
// the per-address ceiling hands the per-client send back to the client's
// /64, so another address from that /64 may still be sent a code.
func TestSendRefundKeyedByPrefix(t *testing.T) {
	srv, _ := testServerWith(t, func(c *config.Config) {
		c.RateLimitPerEmail = config.RateLimit{Count: 100, Window: time.Hour}
		c.RateLimitSendsPerIP = config.RateLimit{Count: 2, Window: time.Hour}
		c.RateLimitPerEmailCeiling = config.RateLimit{Count: 1, Window: time.Hour}
		c.RateLimitPerEmailDaily = config.RateLimit{Count: 100, Window: 24 * time.Hour}
	})
	ctx, now := context.Background(), srv.now()
	if !srv.allowSend(ctx, "a@example.com", v6a, now) {
		t.Fatal("the first send was refused")
	}
	if srv.allowSend(ctx, "a@example.com", v6a, now) {
		t.Fatal("a send over the address's ceiling was allowed")
	}
	if !srv.allowSend(ctx, "b@example.com", v6aOther, now) {
		t.Error("the refused send was not handed back to the client's /64")
	}
}

// Every Refund on a limiter hands back to a key the same function charged
// with Allow on that limiter, written the same way, so a refund can never go
// to an allowance other than the one it was taken from.
func TestLimiterRefundsMatchTheirCharges(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	pairs := 0
	{
		for _, f := range files {
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				type call struct {
					limiter, key string
					pos          token.Pos
				}
				var allows, refunds []call
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					ce, ok := n.(*ast.CallExpr)
					if !ok || len(ce.Args) != 1 {
						return true
					}
					sel, ok := ce.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					c := call{types.ExprString(sel.X), types.ExprString(ce.Args[0]), ce.Pos()}
					switch sel.Sel.Name {
					case "Allow":
						allows = append(allows, c)
					case "Refund":
						refunds = append(refunds, c)
					}
					return true
				})
				for _, r := range refunds {
					matched := false
					for _, a := range allows {
						if a.limiter == r.limiter && a.key == r.key {
							matched = true
						}
					}
					if !matched {
						t.Errorf("%s: %s.Refund(%s) hands back to a key that %s never charges with %s.Allow", fset.Position(r.pos), r.limiter, r.key, fn.Name.Name, r.limiter)
					}
					pairs++
				}
			}
		}
	}
	if pairs < 6 {
		t.Fatalf("found %d refunds, expected at least 6: the test no longer sees the limiters", pairs)
	}
}

// The known-device exemption from the send ceilings stays tied to the full
// address a person signed in from: another address in the same /64 is not
// exempt.
func TestKnownDeviceExemptionStaysExact(t *testing.T) {
	srv, _ := testServerWith(t, func(c *config.Config) {
		c.RateLimitPerEmail = config.RateLimit{Count: 100, Window: time.Hour}
	})
	// Every send is over the per-client cap, so only the exemption lets one
	// through.
	srv.sendsPerIP = ratelimit.New(0, time.Hour)
	ctx, now := context.Background(), srv.now()
	if err := srv.store.RecordAuthEvent(ctx, store.AuthEvent{Email: "a@example.com", EventType: store.AuthEventLogin, Outcome: store.AuthOutcomeOK, ClientIP: v6a, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if !srv.allowSend(ctx, "a@example.com", v6a, now) {
		t.Fatal("the address signed in from is not exempt")
	}
	if srv.allowSend(ctx, "a@example.com", v6aOther, now) {
		t.Error("another address in the same /64 is exempt")
	}
}
