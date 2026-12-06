// The seen-browser cookie: which addresses have signed in on this browser,
// for the new-browser notice alone (new_browser.go).

package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
)

// The known-device cookie (known_device.go) is a throttle: it lasts 30 days
// from the sign-in that set it and holds five addresses, so it forgets a
// browser that a person keeps signed in to for a month, and a shared ward
// computer. Used for the new-browser notice, it told people that their own
// browser was new. This cookie is the notice's own record, and nothing else
// reads it.
//
// Each entry is an HMAC, keyed with the session secret under a label of its
// own, of an address this browser has signed in as. The address is not in
// the cookie, an entry vouches only for the address whose HMAC it is, and an
// entry cannot be made without the key. It is written at every person's
// sign-in (never a guest's or a card's), for about 400 days, the most a
// browser keeps a cookie, with the address's entry first and at most
// seenBrowserMax entries, the oldest dropped first. A malformed or unknown
// entry is ignored, so a forged or tampered cookie only ever means a notice
// is sent.
const (
	seenBrowserCookie = "vps_auth_seen"
	seenBrowserTTL    = 400 * 24 * 60 * 60 // seconds
	seenBrowserMax    = 20
	seenBrowserMACLen = 16
)

// seenBrowserName is the cookie's name (session.HostCookie), so a sibling
// app can neither plant nor shadow it.
func (s *Server) seenBrowserName() string { return s.hostCookie(seenBrowserCookie) }

// seenBrowserEntry is addr's entry. It also covers the address's latest
// sign-out cutoff and the one for everyone, so a sign out on every device,
// an account deletion or an administrator ending everyone's sessions makes
// every browser new again: a browser that signed in before the cutoff, an
// intruder's included, causes a notice at its next sign-in.
func (s *Server) seenBrowserEntry(addr string) string {
	return seenBrowserMAC(s.cfg.SessionSecret, addr, s.seenBrowserCutoff(addr))
}

// seenBrowserCutoff is the later of addr's cutoff and everyone's, in seconds.
func (s *Server) seenBrowserCutoff(addr string) int64 {
	l := s.live
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.cutoffs[addr]
	if e := l.cutoffs[everyoneKey]; e > c {
		c = e
	}
	return c
}

// seenBrowserMAC is the entry for addr under cutoff, keyed with the session
// secret under the seen-browser label, so it can match no other MAC made
// with that secret.
func seenBrowserMAC(secret []byte, addr string, cutoff int64) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("seen-browser\x00"))
	m.Write([]byte(addr))
	m.Write([]byte{0})
	m.Write([]byte(strconv.FormatInt(cutoff, 10)))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:seenBrowserMACLen])
}

// seenBrowserEntries reads the cookie's entries, at most seenBrowserMax of
// them, each of the length an entry has.
func (s *Server) seenBrowserEntries(r *http.Request) []string {
	ck, err := r.Cookie(s.seenBrowserName())
	if err != nil {
		return nil
	}
	want := base64.RawURLEncoding.EncodedLen(seenBrowserMACLen)
	var out []string
	for _, e := range strings.Split(ck.Value, ".") {
		if len(e) == want && len(out) < seenBrowserMax {
			out = append(out, e)
		}
	}
	return out
}

// seenBrowser reports whether this browser has signed in as addr, as far as
// its cookie says. Every entry is compared, so the time taken does not depend
// on which one matches.
func (s *Server) seenBrowser(r *http.Request, addr string) bool {
	mine := []byte(s.seenBrowserEntry(addr))
	ok := 0
	for _, e := range s.seenBrowserEntries(r) {
		ok |= subtle.ConstantTimeCompare([]byte(e), mine)
	}
	return ok == 1
}

// rememberSeenBrowser records that addr has just signed in on this browser:
// its entry first, then the others the cookie held, the oldest dropped past
// seenBrowserMax.
func (s *Server) rememberSeenBrowser(w http.ResponseWriter, r *http.Request, addr string) {
	mine := s.seenBrowserEntry(addr)
	keep := []string{mine}
	for _, e := range s.seenBrowserEntries(r) {
		if e != mine && len(keep) < seenBrowserMax {
			keep = append(keep, e)
		}
	}
	s.setHostCookie(w, s.seenBrowserName(), strings.Join(keep, "."), seenBrowserTTL, http.SameSiteLaxMode)
}
