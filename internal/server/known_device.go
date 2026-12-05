// The known-device cookie: which addresses have signed in on this browser.

package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"strings"
	"time"
)

// While the site's budget of wrong codes is spent (G59), a code is checked
// and sent for a request from outside the listed networks only if the browser
// has signed in with that address before. That was first decided by the
// (address, client IP) history, which anyone behind the same address (a
// carrier NAT, public or guest wifi) could read: a known address was answered
// "incorrect" and any other "paused". This cookie belongs to one browser,
// so it says nothing to anyone else.
//
// Each entry is the time it was issued and an HMAC, keyed with the session
// secret, of the address and that time. The address itself is not in the
// cookie, and an entry is checked only against the address a request names,
// so an entry for one address never vouches for another, and an entry cannot
// be made or extended without the key. It records that the browser signed
// in, not a session, so signing out keeps it.

const (
	knownDeviceCookie = "vps_auth_device"
	knownDeviceTTL    = 30 * 24 * time.Hour // as knownDeviceWindow
	knownDeviceMax    = 5                   // addresses kept, newest first
	knownDeviceMACLen = 16
)

// knownDeviceName is the cookie's name: __Host- under TLS, as
// passkeyHereName, so a sibling app can neither plant nor shadow it.
func (s *Server) knownDeviceName() string {
	if s.cfg.CookieInsecure {
		return knownDeviceCookie
	}
	return "__Host-" + knownDeviceCookie
}

// knownDeviceMAC is the entry's HMAC for addr issued at issued.
func (s *Server) knownDeviceMAC(addr string, issued int64) []byte {
	m := hmac.New(sha256.New, s.cfg.SessionSecret)
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(issued))
	m.Write([]byte("known-device\x00"))
	m.Write(t[:])
	m.Write([]byte(addr))
	return m.Sum(nil)[:knownDeviceMACLen]
}

func (s *Server) knownDeviceEntry(addr string, issued int64) string {
	b := make([]byte, 8, 8+knownDeviceMACLen)
	binary.BigEndian.PutUint64(b, uint64(issued))
	return base64.RawURLEncoding.EncodeToString(append(b, s.knownDeviceMAC(addr, issued)...))
}

// knownDeviceEntries reads the cookie's well-formed entries, at most
// knownDeviceMax, with the time each was issued.
func (s *Server) knownDeviceEntries(r *http.Request) (entries []string, issued []int64) {
	ck, err := r.Cookie(s.knownDeviceName())
	if err != nil {
		return nil, nil
	}
	for _, e := range strings.Split(ck.Value, ".") {
		b, err := base64.RawURLEncoding.DecodeString(e)
		if err != nil || len(b) != 8+knownDeviceMACLen || len(entries) == knownDeviceMax {
			continue
		}
		entries = append(entries, e)
		issued = append(issued, int64(binary.BigEndian.Uint64(b[:8])))
	}
	return entries, issued
}

// knownDevice reports whether the request carries an entry, issued within
// knownDeviceTTL and not in the future, whose HMAC is right for addr. Every
// entry is checked, so the time taken does not depend on which one matches.
func (s *Server) knownDevice(r *http.Request, addr string, now time.Time) bool {
	entries, issued := s.knownDeviceEntries(r)
	ok := 0
	for i, e := range entries {
		b, _ := base64.RawURLEncoding.DecodeString(e)
		fresh := issued[i] <= now.Unix() && now.Sub(time.Unix(issued[i], 0)) < knownDeviceTTL
		match := subtle.ConstantTimeCompare(b[8:], s.knownDeviceMAC(addr, issued[i])) == 1
		if fresh && match {
			ok = 1
		}
	}
	return ok == 1
}

// rememberKnownDevice records that addr has just signed in on this browser,
// newest first, dropping the address's older entry, entries past
// knownDeviceTTL, and the oldest past knownDeviceMax.
func (s *Server) rememberKnownDevice(w http.ResponseWriter, r *http.Request, addr string, now time.Time) {
	keep := []string{s.knownDeviceEntry(addr, now.Unix())}
	entries, issued := s.knownDeviceEntries(r)
	for i, e := range entries {
		b, _ := base64.RawURLEncoding.DecodeString(e)
		if len(keep) == knownDeviceMax || now.Sub(time.Unix(issued[i], 0)) >= knownDeviceTTL ||
			hmac.Equal(b[8:], s.knownDeviceMAC(addr, issued[i])) {
			continue
		}
		keep = append(keep, e)
	}
	http.SetCookie(w, &http.Cookie{
		Name: s.knownDeviceName(), Value: strings.Join(keep, "."), Path: "/",
		MaxAge: int(knownDeviceTTL.Seconds()), Secure: !s.cfg.CookieInsecure, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}
