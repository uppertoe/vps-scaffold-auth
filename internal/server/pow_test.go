// Tests of the proof of work while the site's budget is spent (pow.go).

package server

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// testPoWBits keeps the tests' puzzles quick: about 256 hashes each.
const testPoWBits = 8

// powServer is siteServer with the proof of work on.
func powServer(t *testing.T) (*Server, *captureSender, func(time.Duration)) {
	t.Helper()
	srv, sender, tick := siteServer(t)
	srv.cfg.OTPPoWBits = testPoWBits
	return srv, sender, tick
}

var rePoW = regexp.MustCompile(`<input type="hidden" name="pow" value="([A-Za-z0-9_-]+)" data-pow-salt="([0-9a-f]+)" data-pow-bits="(\d+)"( data-pow-auto)?>`)

// powChallenge is a challenge as a page carries it.
type powChallenge struct {
	token, salt string
	bits        int
	auto        bool
}

// challengesIn are the challenges on a page, one per form.
func challengesIn(body string) []powChallenge {
	var out []powChallenge
	for _, m := range rePoW.FindAllStringSubmatch(body, -1) {
		b, _ := strconv.Atoi(m[3])
		out = append(out, powChallenge{token: m[1], salt: m[2], bits: b, auto: m[4] != ""})
	}
	return out
}

// challengeIn is the page's challenge, which every form on it shares.
func challengeIn(t *testing.T, body string) powChallenge {
	t.Helper()
	cs := challengesIn(body)
	if len(cs) == 0 {
		t.Fatalf("no proof-of-work challenge on the page:\n%s", body)
	}
	for _, c := range cs[1:] {
		if c.token != cs[0].token {
			t.Fatalf("the page's forms carry different challenges: %+v", cs)
		}
	}
	return cs[0]
}

// solveCounter is the first counter that meets bits for salt.
func solveCounter(t *testing.T, saltHex string, bits int) uint64 {
	t.Helper()
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		t.Fatal(err)
	}
	for n := uint64(0); ; n++ {
		if powZeroBits(salt, n) >= bits {
			return n
		}
	}
}

// solve is the field's value once code.js has solved the challenge.
func solve(t *testing.T, c powChallenge) string {
	t.Helper()
	return c.token + "." + strconv.FormatUint(solveCounter(t, c.salt, c.bits), 10)
}

// isPaused says the page refused the code without a comparison.
func isPaused(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusTooManyRequests && strings.Contains(html.UnescapeString(rec.Body.String()), msgSitePaused)
}

// isCompared says the code was compared and found wrong.
func isCompared(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusUnauthorized && strings.Contains(rec.Body.String(), "Incorrect code")
}

// A new device off the network signs in while paused with a proof of work:
// /request holds the code, and its page marks the challenge for "Send a new
// code" at once (data-pow-auto) with no wait; that send with the proof
// sends the code, and the code with a second proof signs in. The pages
// allow exactly the worker that solves the challenge.
func TestPoWNewDeviceSignsInWhilePaused(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender, tick := powServer(t)
	spendSiteBudget(t, srv, tick)
	const ip = "198.51.100.30"
	c := newClient(t, srv.Handler())
	sender.reset()
	tick(2 * time.Second)
	rec := c.postWith("/request", url.Values{"email": {"new@example.com"}}, fromIP(ip))
	if n := sentTo(sender, "new@example.com"); n != 0 {
		t.Fatalf("/request without a proof sent %d codes while paused", n)
	}
	cs := challengesIn(rec.Body.String())
	if len(cs) != 2 || cs[0].auto || !cs[1].auto || cs[0].bits != testPoWBits {
		t.Fatalf("challenges on the held page = %+v, want the code form's and an automatic one on Send a new code", cs)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	worker := "https://auth.example.com/pow-worker.js"
	if !strings.Contains(csp, "; worker-src "+worker) || !strings.Contains(csp, "script-src https://auth.example.com/code.js "+worker) {
		t.Errorf("CSP of a page with a challenge = %q", csp)
	}
	if strings.Contains(csp, "worker-src "+worker+" ") {
		t.Errorf("worker-src names more than the worker: %q", csp)
	}

	// The send code.js makes once the challenge is solved, with no wait.
	rec = c.postWith("/resend-code", url.Values{"pow": {solve(t, cs[1])}}, fromIP(ip))
	code := sender.code()
	if code == "" {
		t.Fatal("Send a new code with a proof sent nothing")
	}
	next := challengeIn(t, rec.Body.String())
	if next.auto || next.token == cs[0].token {
		t.Errorf("the page after the send = %+v, want a fresh challenge, not sent at once", next)
	}
	// Without a proof the right code is not compared.
	rec = c.postWith("/verify-code", url.Values{"code": {code}}, fromIP(ip))
	if !isPaused(rec) {
		t.Fatalf("the right code without a proof = %d", rec.Code)
	}
	next = challengeIn(t, rec.Body.String())
	rec = c.postWith("/verify-code", url.Values{"code": {code}, "pow": {solve(t, next)}}, fromIP(ip))
	if rec.Code != http.StatusFound || c.cookies[session.SessionCookie] == nil {
		t.Fatalf("the right code with a proof = %d:\n%s", rec.Code, rec.Body.String())
	}

	// The worker is served as a script.
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/pow-worker.js", nil))
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") || !strings.Contains(w.Body.String(), "crypto.subtle.digest") {
		t.Errorf("/pow-worker.js = %d %q", w.Code, w.Header().Get("Content-Type"))
	}
}

// Only a good proof replaces the refusal: one forged, expired, spent
// already, made for another address, or too easy is refused as no proof is.
func TestPoWRefusesBadProofs(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _, tick := powServer(t)
	spendSiteBudget(t, srv, tick)
	// page starts a sign-in for addr and returns the client and the code
	// page's challenge.
	ipN := 0
	page := func(addr string) (*client, string, powChallenge) {
		ipN++
		ip := fmt.Sprintf("198.51.100.%d", 100+ipN)
		c := newClient(t, srv.Handler())
		tick(2 * time.Second)
		return c, ip, challengeIn(t, c.postWith("/request", url.Values{"email": {addr}}, fromIP(ip)).Body.String())
	}
	guess := func(c *client, ip, pow string) *httptest.ResponseRecorder {
		return c.postWith("/verify-code", url.Values{"code": {"000000"}, "pow": {pow}}, fromIP(ip))
	}

	t.Run("valid", func(t *testing.T) {
		c, ip, ch := page("user@example.com")
		if rec := guess(c, ip, solve(t, ch)); !isCompared(rec) {
			t.Errorf("a good proof = %d, want the code compared", rec.Code)
		}
	})
	t.Run("no counter, as without JavaScript", func(t *testing.T) {
		c, ip, ch := page("user@example.com")
		if rec := guess(c, ip, ch.token); !isPaused(rec) {
			t.Errorf("the bare token = %d, want paused", rec.Code)
		}
	})
	t.Run("forged", func(t *testing.T) {
		c, ip, ch := page("user@example.com")
		raw, _ := base64.RawURLEncoding.DecodeString(ch.token)
		raw[len(raw)-1] ^= 1
		forged := base64.RawURLEncoding.EncodeToString(raw)
		n := solveCounter(t, ch.salt, ch.bits)
		if rec := guess(c, ip, forged+"."+strconv.FormatUint(n, 10)); !isPaused(rec) {
			t.Errorf("a changed MAC = %d, want paused", rec.Code)
		}
		// A token made with another key.
		key := srv.cfg.SessionSecret
		srv.cfg.SessionSecret = []byte("another-secret-another-secret-00")
		other := srv.newPoW("user@example.com", srv.now(), false)
		srv.cfg.SessionSecret = key
		if rec := guess(c, ip, other.Token+"."+strconv.FormatUint(solveCounter(t, other.Salt, other.Bits), 10)); !isPaused(rec) {
			t.Errorf("a token made with another key = %d, want paused", rec.Code)
		}
	})
	t.Run("expired", func(t *testing.T) {
		c, ip, ch := page("user@example.com")
		sol := solve(t, ch)
		tick(powTTL + time.Second)
		c.postWith("/request", url.Values{"email": {"user@example.com"}}, fromIP(ip))
		if rec := guess(c, ip, sol); !isPaused(rec) {
			t.Errorf("a proof past its ten minutes = %d, want paused", rec.Code)
		}
	})
	t.Run("replayed", func(t *testing.T) {
		c, ip, ch := page("user@example.com")
		sol := solve(t, ch)
		if rec := guess(c, ip, sol); !isCompared(rec) {
			t.Fatalf("the first use = %d, want compared", rec.Code)
		}
		if rec := guess(c, ip, sol); !isPaused(rec) {
			t.Errorf("the same proof again = %d, want paused", rec.Code)
		}
		// Nor for a send.
		tick(2 * time.Second)
		if cs := challengesIn(c.postWith("/resend-code", url.Values{"pow": {sol}}, fromIP(ip)).Body.String()); len(cs) != 2 || cs[1].auto {
			t.Errorf("a spent proof sent with Send a new code: challenges %+v, want held and not sent again at once", cs)
		}
	})
	t.Run("another address", func(t *testing.T) {
		_, _, ch := page("user@example.com")
		c, ip, _ := page("other@example.com")
		if rec := guess(c, ip, solve(t, ch)); !isPaused(rec) {
			t.Errorf("a proof for another address = %d, want paused", rec.Code)
		}
	})
	t.Run("too easy", func(t *testing.T) {
		c, ip, ch := page("user@example.com")
		// A counter that does not meet the difficulty.
		salt, _ := hex.DecodeString(ch.salt)
		var n uint64
		for powZeroBits(salt, n) >= ch.bits {
			n++
		}
		if rec := guess(c, ip, ch.token+"."+strconv.FormatUint(n, 10)); !isPaused(rec) {
			t.Errorf("a counter short of the difficulty = %d, want paused", rec.Code)
		}
		// A genuine token minted at an easier difficulty than the setting.
		srv.cfg.OTPPoWBits = 2
		easy := srv.newPoW("user@example.com", srv.now(), false)
		srv.cfg.OTPPoWBits = testPoWBits
		var m uint64
		eSalt, _ := hex.DecodeString(easy.Salt)
		for powZeroBits(eSalt, m) < 2 || powZeroBits(eSalt, m) >= testPoWBits {
			m++
		}
		if rec := guess(c, ip, easy.Token+"."+strconv.FormatUint(m, 10)); !isPaused(rec) {
			t.Errorf("a token easier than the setting = %d, want paused", rec.Code)
		}
	})
	t.Run("off", func(t *testing.T) {
		c, ip, ch := page("user@example.com")
		sol := solve(t, ch)
		srv.cfg.OTPPoWBits = 0
		defer func() { srv.cfg.OTPPoWBits = testPoWBits }()
		if rec := guess(c, ip, sol); !isPaused(rec) {
			t.Errorf("a proof with OTP_POW_BITS=0 = %d, want paused", rec.Code)
		}
		tick(2 * time.Second)
		if cs := challengesIn(c.postWith("/request", url.Values{"email": {"user@example.com"}}, fromIP(ip)).Body.String()); len(cs) != 0 {
			t.Errorf("a page with OTP_POW_BITS=0 carries %d challenges", len(cs))
		}
	})
}

// A proof replaces only the refusal: each wrong code it carries counts
// towards the address's cap and the site's budget, and an address at its
// cap is told so with a proof as without.
func TestPoWStillCounts(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _, tick := powServer(t)
	srv.cfg.OTPMaxDailyWrong = 2
	spendSiteBudget(t, srv, tick)
	day := srv.codeDay(srv.now())
	siteBefore, _ := srv.store.WrongCodesToday(t.Context(), store.SiteWrongCodes, day)
	const ip = "198.51.100.150"
	c := newClient(t, srv.Handler())
	tick(2 * time.Second)
	body := c.postWith("/request", url.Values{"email": {"capped@example.com"}}, fromIP(ip)).Body.String()
	for i := 0; i < 2; i++ {
		rec := c.postWith("/verify-code", url.Values{"code": {"000000"}, "pow": {solve(t, challengeIn(t, body))}}, fromIP(ip))
		if !isCompared(rec) {
			t.Fatalf("guess %d with a proof = %d", i+1, rec.Code)
		}
		body = rec.Body.String()
	}
	if n, _ := srv.store.WrongCodesToday(t.Context(), "capped@example.com", day); n != 2 {
		t.Errorf("the address's count = %d, want 2", n)
	}
	if n, _ := srv.store.WrongCodesToday(t.Context(), store.SiteWrongCodes, day); n != siteBefore+2 {
		t.Errorf("the site's count = %d, want %d", n, siteBefore+2)
	}
	rec := c.postWith("/verify-code", url.Values{"code": {"000000"}, "pow": {solve(t, challengeIn(t, body))}}, fromIP(ip))
	if !strings.Contains(html.UnescapeString(rec.Body.String()), msgDailyWrongCodes) {
		t.Errorf("an address at its cap with a proof = %d, want the cap's message", rec.Code)
	}
}

// A request the pause does not apply to is set no puzzle: under the budget,
// from the listed network, and from a browser that has signed in with the
// address.
func TestPoWExemptRequestsSkipThePuzzle(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender, tick := powServer(t)
	known := newClient(t, srv.Handler())
	tick(2 * time.Second)
	rec := known.postWith("/request", url.Values{"email": {"known@example.com"}}, fromIP("198.51.100.20"))
	if len(challengesIn(rec.Body.String())) != 0 {
		t.Error("a page under the budget carries a challenge")
	}
	if strings.Contains(rec.Header().Get("Content-Security-Policy"), "worker-src") {
		t.Error("a page under the budget allows a worker")
	}
	if rec := known.postWith("/verify-code", url.Values{"code": {sender.code()}}, fromIP("198.51.100.20")); rec.Code != http.StatusFound {
		t.Fatalf("first sign-in = %d", rec.Code)
	}
	spendSiteBudget(t, srv, tick)

	onNet := newClient(t, srv.Handler())
	tick(2 * time.Second)
	sender.reset()
	rec = onNet.postWith("/request", url.Values{"email": {"new@example.com"}}, fromIP(orgNetIP))
	if len(challengesIn(rec.Body.String())) != 0 || sentTo(sender, "new@example.com") != 1 {
		t.Error("the listed network was set a puzzle, or sent no code")
	}
	if rec := onNet.postWith("/verify-code", url.Values{"code": {"000000"}}, fromIP(orgNetIP)); !isCompared(rec) || len(challengesIn(rec.Body.String())) != 0 {
		t.Errorf("the listed network's guess without a proof = %d", rec.Code)
	}

	known.postForm("/logout", url.Values{})
	tick(2 * time.Second)
	sender.reset()
	rec = known.postWith("/request", url.Values{"email": {"known@example.com"}}, fromIP("198.51.100.20"))
	if len(challengesIn(rec.Body.String())) != 0 || sentTo(sender, "known@example.com") != 1 {
		t.Error("a known browser was set a puzzle, or sent no code")
	}
	if rec := known.postWith("/verify-code", url.Values{"code": {"000000"}}, fromIP("198.51.100.20")); !isCompared(rec) {
		t.Errorf("a known browser's guess without a proof = %d", rec.Code)
	}
	// The same browser with another address is not exempt.
	tick(2 * time.Second)
	if len(challengesIn(known.postWith("/request", url.Values{"email": {"other@example.com"}}, fromIP("198.51.100.20")).Body.String())) == 0 {
		t.Error("a known browser with another address was set no puzzle")
	}
}

// While paused, with the proof of work, an address that may sign in and one
// that may not are answered alike, page for page, challenge for challenge:
// the same fields, the same difficulty, the same token length, and the same
// automatic send.
func TestPoWMatchesForDecoy(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _, tick := powServer(t)
	spendSiteBudget(t, srv, tick)
	trace := func(addr string) []string {
		var out []string
		var last string
		note := func(step string, rec *httptest.ResponseRecorder) {
			var set []string
			for _, ck := range rec.Result().Cookies() {
				set = append(set, fmt.Sprintf("%s(%d)", ck.Name, ck.MaxAge))
			}
			body := rec.Body.String()
			last = body
			for _, ch := range challengesIn(body) {
				body = strings.ReplaceAll(body, ch.token, fmt.Sprintf("TOKEN%d", len(ch.token)))
				body = strings.ReplaceAll(body, ch.salt, fmt.Sprintf("SALT%d", len(ch.salt)))
			}
			out = append(out, fmt.Sprintf("%s: %d %v %s\n%s", step, rec.Code, set, rec.Header().Get("Content-Security-Policy"), strings.ReplaceAll(body, addr, "ADDR")))
		}
		c := newClient(t, srv.Handler())
		const ip = "198.51.100.60"
		tick(2 * time.Second)
		note("request", c.postWith("/request", url.Values{"email": {addr}}, fromIP(ip)))
		held := challengesIn(last)
		note("auto send", c.postWith("/resend-code", url.Values{"pow": {solve(t, held[len(held)-1])}, "auto": {"1"}}, fromIP(ip)))
		if strings.Contains(last, "We have sent a new code") {
			t.Errorf("%s: the automatic send says a new code was sent", addr)
		}
		note("guess with a proof", c.postWith("/verify-code", url.Values{"code": {"nope"}, "pow": {solve(t, challengeIn(t, last))}}, fromIP(ip)))
		note("guess without", c.postWith("/verify-code", url.Values{"code": {"000000"}}, fromIP(ip)))
		tick(2 * time.Second)
		note("resend without", c.postWith("/resend-code", url.Values{}, fromIP(ip)))
		if !strings.Contains(last, "We have sent a new code") {
			t.Errorf("%s: a press of Send a new code does not say a new code was sent", addr)
		}
		note("guess with a proof", c.postWith("/verify-code", url.Values{"code": {"000000"}, "pow": {solve(t, challengeIn(t, last))}}, fromIP(ip)))
		return out
	}
	real, decoy := trace("user@example.com"), trace("nobody@outsider.com")
	sawPause, sawChallenge := false, false
	for i := range real {
		if real[i] != decoy[i] {
			t.Errorf("step %d differs:\nreal:  %.600s\ndecoy: %.600s", i, real[i], decoy[i])
		}
		sawPause = sawPause || strings.Contains(html.UnescapeString(real[i]), msgSitePaused)
		sawChallenge = sawChallenge || strings.Contains(real[i], `data-pow-salt="SALT32"`)
	}
	if !sawPause || !sawChallenge {
		t.Errorf("the traces show no pause (%v) or no challenge (%v)", sawPause, sawChallenge)
	}
}

// An invitation's code step takes the proof of work too: the held send and
// the code each with a proof accept the invitation.
func TestPoWOnAnInvitation(t *testing.T) {
	// Standard build only: invitations are closed in the demonstration build.
	standardOnly(t)
	srv, sender, ml, c := inviteAdmin(t)
	srv.cfg.OTPMaxDailyWrongSite = 2
	srv.cfg.OTPPoWBits = testPoWBits
	invite(t, c, adminInviteForm("k.lee@metro.example"))
	token := strings.TrimPrefix(inviteLinkIn(t, ml.waitFor(1, invitationsTo("k.lee@metro.example"))[0]), "/invite/")
	// Spend the budget from elsewhere.
	for i := 0; i < 2; i++ {
		g := newClient(t, srv.Handler())
		g.postWith("/request", url.Values{"email": {"x@example.com"}}, fromIP(fmt.Sprintf("203.0.113.%d", 50+i)))
		g.postWith("/verify-code", url.Values{"code": {"nope"}}, fromIP(fmt.Sprintf("203.0.113.%d", 50+i)))
	}
	p := newClient(t, srv.Handler())
	sender.reset()
	rec := p.postWith("/invite/send", url.Values{"token": {token}}, fromIP("198.51.100.70"))
	if n := sentTo(sender, "k.lee@metro.example"); n != 0 {
		t.Fatalf("the invitation's send without a proof sent %d codes", n)
	}
	cs := challengesIn(rec.Body.String())
	if len(cs) != 2 || !cs[1].auto {
		t.Fatalf("challenges on the invitation's held page = %+v", cs)
	}
	sender.reset()
	p.postWith("/invite/send", url.Values{"token": {token}, "pow": {solve(t, cs[1])}}, fromIP("198.51.100.70"))
	code := sender.code()
	if code == "" {
		t.Fatal("the invitation's send with a proof sent nothing")
	}
	rec = p.postWith("/verify-code", url.Values{"code": {code}, "token": {token}}, fromIP("198.51.100.70"))
	if !isPaused(rec) || !strings.Contains(rec.Body.String(), "<b>Fellowship enquiries</b>") {
		t.Fatalf("the right code without a proof = %d", rec.Code)
	}
	rec = p.postWith("/verify-code", url.Values{"code": {code}, "token": {token}, "pow": {solve(t, challengeIn(t, rec.Body.String()))}}, fromIP("198.51.100.70"))
	if rec.Code != http.StatusFound || p.cookies[session.SessionCookie] == nil {
		t.Fatalf("the right code with a proof = %d:\n%s", rec.Code, rec.Body.String())
	}
}

// The worker runs under its own response's policy, which allows nothing.
func TestPowWorkerHasItsOwnPolicy(t *testing.T) {
	srv, _ := testServer(t)
	rec := newClient(t, srv.Handler()).get("/pow-worker.js", nil)
	if rec.Header().Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("worker headers: CSP %q, nosniff %q", rec.Header().Get("Content-Security-Policy"), rec.Header().Get("X-Content-Type-Options"))
	}
}

// sentTo counts the emails sent to addr within a short wait. A test that has
// just spent the site budget may still be sending other mail (codes to the
// addresses it used, and the administrators' pause alert) in the background,
// so it counts only the address under test.
func sentTo(s *captureSender, addr string) int {
	n := 0
	deadline := time.After(300 * time.Millisecond)
	for {
		select {
		case m := <-s.sent:
			if m.To == addr {
				n++
			}
		case <-deadline:
			return n
		}
	}
}
