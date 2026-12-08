// G11 extended to the whole response: regression-mining register CRM-003
// (vps-base-template docs/assurance/regression-mining/CRM-003.yaml). The
// upstream fault, Django CVE-2024-45231, was a password-reset form whose
// status differed when sending the email failed. The other G11 tests compare
// the page, the status and the cookie names on the main path; this one
// compares every part of every answer an outsider can see, and the stored
// state the next step reads, for an address that may sign in and a decoy,
// under a mail relay that refuses, one that hangs, the per-address send
// limit and the daily cap on wrong codes.

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
)

// The two addresses are the same length, so that nothing sized by the
// address (the state cookie, a page's length) differs for that reason
// alone. The first is staff (testServerWith's example.com); the second may
// not sign in anywhere.
const (
	enumKnown = "user@example.com"
	enumDecoy = "user@exbmple.com"
	// enumControl is a third address, asked for after each trace on the same
	// server, to see whether the trace left global state behind that tells
	// the two apart.
	enumControl = "ctrl@example.com"
)

// enumSender wraps the capture sender: refuse fails every message with a
// code, and hold keeps every such message waiting until the test ends.
type enumSender struct {
	*captureSender
	refuse bool
	hold   chan struct{}
}

func (e *enumSender) Send(ctx context.Context, m email.Message) error {
	if reDigits.MatchString(m.Text) {
		if e.refuse {
			return errors.New("relay refused")
		}
		if e.hold != nil {
			select {
			case <-e.hold:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return e.captureSender.Send(ctx, m)
}

// enumCondition is one condition both addresses are traced under.
type enumCondition struct {
	name   string
	adjust func(*config.Config)
	mail   func(*captureSender, *testing.T) email.Sender
	// prime runs before the trace, for both addresses alike.
	prime func(t *testing.T, srv *Server, tick func(time.Duration), addr string)
}

func enumConditions() []enumCondition {
	base := func(c *config.Config) {
		c.OTPMaxAttempts = 3
		c.OTPMaxTotalAttempts = 50
		c.OTPResendCooldown = time.Second
		c.RateLimitPerEmailCeiling = config.RateLimit{Count: 100, Window: time.Hour}
	}
	return []enumCondition{
		{name: "mail relay refuses", adjust: base, mail: func(c *captureSender, _ *testing.T) email.Sender {
			return &enumSender{captureSender: c, refuse: true}
		}},
		{name: "mail relay hangs", adjust: base, mail: func(c *captureSender, t *testing.T) email.Sender {
			hold := make(chan struct{})
			t.Cleanup(func() { close(hold) })
			return &enumSender{captureSender: c, hold: hold}
		}},
		{name: "per-address send limit reached", adjust: func(c *config.Config) {
			base(c)
			c.RateLimitPerEmail = config.RateLimit{Count: 1, Window: time.Hour}
		}},
		{name: "daily cap on wrong codes reached", adjust: func(c *config.Config) {
			base(c)
			c.OTPMaxDailyWrong = 2
		}, prime: func(t *testing.T, srv *Server, tick func(time.Duration), addr string) {
			// Two wrong codes, from another network, reach the cap first.
			c := newClient(t, srv.Handler())
			c.postWith("/request", url.Values{"email": {addr}}, fromIP("198.51.100.9"))
			for i := 0; i < 2; i++ {
				c.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP("198.51.100.9"))
			}
			tick(2 * time.Second)
		}},
	}
}

// reToken matches anything that looks like a per-request token, nonce,
// signature or ciphertext. Each is replaced by its length and alphabet, so
// that two answers with different random values but the same shape match,
// and two answers whose tokens differ in length do not.
var reToken = regexp.MustCompile(`[A-Za-z0-9_\-+/]{20,}={0,2}`)

func tokenShape(s string) string {
	return reToken.ReplaceAllStringFunc(s, func(m string) string {
		class := "b64url"
		if strings.ContainsAny(m, "+/") {
			class = "b64"
		}
		if regexp.MustCompile(`^[0-9a-f]+$`).MatchString(m) {
			class = "hex"
		}
		return fmt.Sprintf("<%s:%d>", class, len(m))
	})
}

// enumMask takes the address out of s, then the tokens.
func enumMask(s, addr string) string {
	s = strings.ReplaceAll(s, addr, "ADDR")
	s = strings.ReplaceAll(s, url.QueryEscape(addr), "ADDR")
	return tokenShape(s)
}

// enumAnswer is everything an outsider can see of one answer: the status,
// every header but Date (each value masked), every Set-Cookie attribute, the
// redirect target and the body.
func enumAnswer(step, addr string, rec *httptest.ResponseRecorder) string {
	res := rec.Result()
	var hdr []string
	for k, vs := range res.Header {
		if k == "Date" || k == "Set-Cookie" {
			continue
		}
		for _, v := range vs {
			hdr = append(hdr, k+": "+enumMask(v, addr))
		}
	}
	sort.Strings(hdr)
	var cookies []string
	for _, ck := range res.Cookies() {
		cookies = append(cookies, fmt.Sprintf("%s value=%s path=%q domain=%q max-age=%d expires-set=%v secure=%v httponly=%v samesite=%d",
			ck.Name, enumMask(ck.Value, addr), ck.Path, ck.Domain, ck.MaxAge, !ck.Expires.IsZero(), ck.Secure, ck.HttpOnly, ck.SameSite))
	}
	sort.Strings(cookies)
	return fmt.Sprintf("%s: %d\nlocation: %s\nheaders:\n  %s\ncookies:\n  %s\nbody:\n%s", step, rec.Code,
		enumMask(rec.Header().Get("Location"), addr), strings.Join(hdr, "\n  "), strings.Join(cookies, "\n  "), enumMask(rec.Body.String(), addr))
}

// enumState is the stored state the next step reads for addr, by shape:
// whether a code is live, whether it was issued within the cooldown, and the
// day's count of wrong codes.
func enumState(t *testing.T, srv *Server, addr string) string {
	t.Helper()
	ctx := context.Background()
	now := srv.now()
	live, err := srv.store.HasRecentCode(ctx, addr, now)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := srv.store.HasRecentCode(ctx, addr, now.Add(srv.cfg.OTPTTL-srv.cfg.OTPResendCooldown))
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := srv.store.WrongCodesToday(ctx, addr, srv.codeDay(now))
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("state: live=%v fresh=%v wrong-today=%d", live, fresh, wrong)
}

// enumTrace builds a server under cond, takes addr through every step an
// outsider can take, and records each answer and the state after it. It ends
// with the control address's first request on the same server.
func enumTrace(t *testing.T, cond enumCondition, addr string) []string {
	t.Helper()
	var srv *Server
	var capture *captureSender
	srv, capture = testServerWith(t, cond.adjust)
	if cond.mail != nil {
		srv.sender = cond.mail(capture, t)
	}
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return clock }
	tick := func(d time.Duration) {
		clock = clock.Add(d)
		srv.now = func() time.Time { return clock }
	}
	if cond.prime != nil {
		cond.prime(t, srv, tick, addr)
	}
	var out []string
	note := func(step string, rec *httptest.ResponseRecorder) {
		out = append(out, enumAnswer(step, addr, rec)+"\n"+enumState(t, srv, addr))
	}
	const ip = "203.0.113.20"
	c := newClient(t, srv.Handler())
	note("login", c.get("/login?rd="+url.QueryEscape("https://harness.example.com/"), fromIP(ip)))
	note("request", c.postWith("/request", url.Values{"email": {addr}, "rd": {"https://harness.example.com/"}}, fromIP(ip)))
	note("request again within the cooldown", c.postWith("/request", url.Values{"email": {addr}}, fromIP(ip)))
	for i := 1; i <= 2; i++ {
		note(fmt.Sprintf("wrong code %d", i), c.postWith("/verify-code", url.Values{"code": {"000000"}}, fromIP(ip)))
	}
	tick(2 * time.Second)
	note("resend", c.postWith("/resend-code", url.Values{}, fromIP(ip)))
	note("wrong code after resend", c.postWith("/verify-code", url.Values{"code": {"000000"}}, fromIP(ip)))
	tick(2 * time.Second)
	note("request after the cooldown", c.postWith("/request", url.Values{"email": {addr}}, fromIP(ip)))
	note("wrong code after the new request", c.postWith("/verify-code", url.Values{"code": {"000000"}}, fromIP(ip)))
	// Mail sent on detached goroutines settles before the control request,
	// as it would for a person who waits a moment.
	time.Sleep(50 * time.Millisecond)
	ctrl := newClient(t, srv.Handler())
	rec := ctrl.postWith("/request", url.Values{"email": {enumControl}}, fromIP("203.0.113.21"))
	out = append(out, enumAnswer("control address's request after the trace", enumControl, rec)+"\n"+enumState(t, srv, enumControl))
	return out
}

// Under each condition, every answer and the state after it are the same
// for an address that may sign in and for a decoy.
func TestEnumerationFullResponseMatchesForDecoy(t *testing.T) {
	for _, cond := range enumConditions() {
		t.Run(cond.name, func(t *testing.T) {
			known := enumTrace(t, cond, enumKnown)
			decoy := enumTrace(t, cond, enumDecoy)
			if len(known) != len(decoy) {
				t.Fatalf("traces differ in length: %d and %d", len(known), len(decoy))
			}
			for i := range known {
				if known[i] != decoy[i] {
					t.Errorf("step %d differs:\n--- may sign in\n%s\n--- decoy\n%s", i, known[i], decoy[i])
				}
			}
		})
	}
}

// The trace reaches the condition it names, so a condition that silently
// stopped applying cannot pass by default.
func TestEnumerationConditionsApply(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	for _, cond := range enumConditions() {
		t.Run(cond.name, func(t *testing.T) {
			tr := strings.Join(enumTrace(t, cond, enumKnown), "\n")
			switch cond.name {
			case "per-address send limit reached", "mail relay refuses", "mail relay hangs":
				if !strings.Contains(tr, "state: live=true") {
					t.Errorf("no code was ever live:\n%.2000s", tr)
				}
			case "daily cap on wrong codes reached":
				if !strings.Contains(tr, "wrong-today=2") {
					t.Errorf("the daily cap was not reached:\n%.2000s", tr)
				}
			}
		})
	}
}

// enumAnswer sees a difference in any one header, cookie attribute or token
// length, so the comparison above is not blind to them.
func TestEnumAnswerSeesEachPart(t *testing.T) {
	mk := func(f func(w http.ResponseWriter)) string {
		rec := httptest.NewRecorder()
		f(rec)
		return enumAnswer("x", enumKnown, rec)
	}
	base := func(w http.ResponseWriter) {
		http.SetCookie(w, &http.Cookie{Name: "s", Value: strings.Repeat("a", 32), Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(200)
	}
	want := mk(base)
	if mk(base) != want {
		t.Fatal("the same answer was recorded differently")
	}
	same := mk(func(w http.ResponseWriter) {
		http.SetCookie(w, &http.Cookie{Name: "s", Value: strings.Repeat("b", 32), Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(200)
	})
	if same != want {
		t.Error("a different random value of the same shape was recorded as a difference")
	}
	for name, f := range map[string]func(w http.ResponseWriter){
		"max-age": func(w http.ResponseWriter) {
			http.SetCookie(w, &http.Cookie{Name: "s", Value: strings.Repeat("a", 32), Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 599})
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(200)
		},
		"token length": func(w http.ResponseWriter) {
			http.SetCookie(w, &http.Cookie{Name: "s", Value: strings.Repeat("a", 33), Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(200)
		},
		"header": func(w http.ResponseWriter) {
			http.SetCookie(w, &http.Cookie{Name: "s", Value: strings.Repeat("a", 32), Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(200)
		},
		"samesite": func(w http.ResponseWriter) {
			http.SetCookie(w, &http.Cookie{Name: "s", Value: strings.Repeat("a", 32), Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 600})
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(200)
		},
	} {
		if mk(f) == want {
			t.Errorf("a difference in %s was not seen", name)
		}
	}
}
