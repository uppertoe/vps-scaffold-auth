// Proof of work while the site's budget of wrong codes is spent (G59, G60).

package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"log/slog"
	"math/bits"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Once the site's budget of wrong codes is spent (G59), a request from
// outside the listed networks, from a browser with no known-device entry for
// the address, has its code checked, and is sent a code, only with a proof
// of work: a counter n such that SHA-256(salt || n), n as eight bytes big
// endian, starts with at least the configured number of zero bits
// (config.DefaultOTPPoWBits). A genuine new device
// still signs in, a second or two slower; mass guessing costs that much per
// guess. The proof replaces only the refusal of a new device: the guess it
// carries still counts against the address's cap and the site's budget.
//
// Every code page carries a challenge while the site is paused and the
// request is not exempt (powFor). The challenge is a token in a hidden field:
//
//	version (1) | expiry, Unix seconds (8) | bits (1) | salt (16) | MAC (16)
//
// The MAC is an HMAC, keyed with a key derived from the session secret for
// this purpose alone, of the first four parts and a hash of the address the
// sign-in is for, so a challenge solved for one address cannot be spent on
// another. The address itself is not in the token. code.js solves it in a
// worker (/pow-worker.js) and posts the token back as "token.n". Each salt is
// accepted once (powGuard), until the token expires.
//
// A challenge is the same in shape and difficulty for every address, and
// whether a page carries one depends only on the site's count, the network
// and the browser's own cookie, never on the address, so it says nothing
// about who may sign in.

const (
	powVersion  = 1
	powTTL      = 10 * time.Minute
	powSaltLen  = 16
	powMACLen   = 16
	powHeadLen  = 1 + 8 + 1 + powSaltLen
	powTokenLen = powHeadLen + powMACLen
	// powGuardMax bounds the salts remembered. Each needs a solved
	// challenge; past the bound, proofs are refused (fail closed, which is
	// the hard pause) until entries expire.
	powGuardMax = 100000
)

//go:embed static/pow-worker.js
var powWorkerScript []byte

// handlePowWorker serves /pow-worker.js, the worker that solves the
// challenge. It needs nothing from the request and holds nothing secret.
func (s *Server) handlePowWorker(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	// A worker runs under its own response's policy: this one may load and
	// run nothing else.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; "+noFraming)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(powWorkerScript)
}

// powWorkerURL is the worker's full address, as a page's CSP names it.
func (s *Server) powWorkerURL() string { return s.publicOrigin() + "/pow-worker.js" }

// powPage is a challenge as a code page carries it. Auto marks the challenge
// on a page whose code was held for the pause, so that code.js sends "Send a
// new code" with the proof as soon as it is solved.
type powPage struct {
	Token string
	Salt  string // hex, for the worker
	Bits  int
	Auto  bool
}

// powKey is the challenges' HMAC key, derived from the session secret and
// separated from every other use of it.
func (s *Server) powKey() []byte {
	m := hmac.New(sha256.New, s.cfg.SessionSecret)
	m.Write([]byte("vps-auth proof-of-work key v1"))
	return m.Sum(nil)
}

// powMAC is the MAC of a token's head for the address emailAddr.
func (s *Server) powMAC(head []byte, emailAddr string) []byte {
	bind := sha256.Sum256([]byte("pow-bind\x00" + emailAddr))
	m := hmac.New(sha256.New, s.powKey())
	m.Write([]byte("pow\x00"))
	m.Write(head)
	m.Write(bind[:])
	return m.Sum(nil)[:powMACLen]
}

// newPoW mints a challenge for emailAddr at the configured difficulty.
func (s *Server) newPoW(emailAddr string, now time.Time, auto bool) *powPage {
	head := make([]byte, powHeadLen, powTokenLen)
	head[0] = powVersion
	binary.BigEndian.PutUint64(head[1:9], uint64(now.Add(powTTL).Unix()))
	head[9] = byte(s.cfg.OTPPoWBits)
	salt := head[10:powHeadLen]
	if _, err := rand.Read(salt); err != nil {
		slog.Error("proof of work", "err", logErr(err))
		return nil
	}
	tok := append(head, s.powMAC(head, emailAddr)...)
	return &powPage{
		Token: base64.RawURLEncoding.EncodeToString(tok),
		Salt:  hex.EncodeToString(salt),
		Bits:  s.cfg.OTPPoWBits,
		Auto:  auto,
	}
}

// siteSpent reports whether the site's budget of wrong codes is spent today.
// An unknown count is taken as spent.
func (s *Server) siteSpent(r *http.Request, now time.Time) bool {
	n, err := s.store.WrongCodesToday(r.Context(), store.SiteWrongCodes, s.codeDay(now))
	if err != nil {
		slog.Error("site wrong-code count (treating as spent)", "err", logErr(err))
		return true
	}
	return n >= s.maxSiteDailyWrong()
}

// powFor is the challenge a code page for emailAddr carries: one while the
// site is paused for this request, none otherwise or with a difficulty of 0 (tests only).
func (s *Server) powFor(r *http.Request, emailAddr string, now time.Time, auto bool) *powPage {
	if s.cfg.OTPPoWBits <= 0 || !s.siteSpent(r, now) || s.exemptFromSitePause(r, emailAddr, now) {
		return nil
	}
	return s.newPoW(emailAddr, now, auto)
}

// powSolved reports whether the request carries a solved challenge for
// emailAddr: a token this gateway signed for the address, not expired, at
// the configured difficulty or harder, whose counter meets it, and whose salt
// has not been spent. A good proof spends the salt.
func (s *Server) powSolved(r *http.Request, emailAddr string, now time.Time) bool {
	if s.cfg.OTPPoWBits <= 0 {
		return false
	}
	tok, ctr, ok := strings.Cut(r.PostFormValue("pow"), ".")
	if !ok || len(tok) > 2*powTokenLen || len(ctr) > 20 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(raw) != powTokenLen || raw[0] != powVersion {
		return false
	}
	head := raw[:powHeadLen]
	if !hmac.Equal(raw[powHeadLen:], s.powMAC(head, emailAddr)) {
		return false
	}
	exp := int64(binary.BigEndian.Uint64(head[1:9]))
	if now.Unix() >= exp || exp > now.Add(powTTL).Unix() {
		return false
	}
	need := int(head[9])
	if need < s.cfg.OTPPoWBits {
		return false
	}
	n, err := strconv.ParseUint(ctr, 10, 64)
	if err != nil {
		return false
	}
	salt := head[10:powHeadLen]
	if powZeroBits(salt, n) < need {
		return false
	}
	return s.powUsed.use(salt, exp, now)
}

// powZeroBits is how many zero bits SHA-256(salt || n) starts with, up to 32.
func powZeroBits(salt []byte, n uint64) int {
	buf := make([]byte, 0, len(salt)+8)
	buf = append(buf, salt...)
	buf = binary.BigEndian.AppendUint64(buf, n)
	h := sha256.Sum256(buf)
	return bits.LeadingZeros32(binary.BigEndian.Uint32(h[:4]))
}

// powGuard makes each challenge single-use. Spent salts are held in memory
// until their token expires: a restart forgets them, which lets a proof
// solved before the restart be spent once more within its ten minutes, for
// one more guess that still counts against the address and the site. The
// passkey guard's table is not shared, so a flood of proofs cannot crowd out
// passkey sign-ins.
type powGuard struct {
	mu        sync.Mutex
	used      map[[powSaltLen]byte]int64
	nextSweep time.Time
	// fullLogged says the full guard has been logged since it last had room.
	fullLogged bool
}

func newPowGuard() *powGuard {
	return &powGuard{used: make(map[[powSaltLen]byte]int64)}
}

// use reports whether salt is unspent, and spends it until exp.
func (g *powGuard) use(salt []byte, exp int64, now time.Time) bool {
	var k [powSaltLen]byte
	copy(k[:], salt)
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.After(g.nextSweep) {
		for key, e := range g.used {
			if e <= now.Unix() {
				delete(g.used, key)
			}
		}
		g.nextSweep = now.Add(time.Minute)
	}
	if _, spent := g.used[k]; spent {
		return false
	}
	if len(g.used) >= powGuardMax {
		// Full: every proof is refused, which is the hard pause. Said once
		// per filling, so an operator sees it.
		if !g.fullLogged {
			g.fullLogged = true
			slog.Warn("proof of work: the most proofs are spent in the window, so every proof is refused until some expire; sign-in codes are paused for new devices", "count", powGuardMax, "window", powTTL.String())
		}
		return false
	}
	g.fullLogged = false
	g.used[k] = exp
	return true
}
