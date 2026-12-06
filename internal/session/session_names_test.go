package session

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// oldNamesEnd is when the transition to the __Secure- names ends. It must be
// at least the date the last server pinned this release, plus SESSION_MAX_AGE
// (90 days at most on the servers), plus 30 days, so that no cookie set under
// the old session name by an earlier release can still be a session after
// it. 30 June 2027 covers a pin by 1 March 2027; check it again when each
// server pins the release, and move it later if a pin comes after that.
var oldNamesEnd = time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC)

// A reminder: after oldNamesEnd this test fails until the transition is
// removed. Remove the fallback in sessionCookie, expireOldSessionName and
// OneSessionCookie, the old mark in MarkSignedOut and LatestSignedOut, and
// this test; rows G73 and G74 say what goes. cmd/benchload/main.go sends the
// session under the old name (session.SessionCookie, lines 184 and 259) and
// must send session.SharedCookie(true, session.SessionCookie) against a
// gateway under TLS. The plain names in the Caddy catalogues stay:
// development, without TLS, uses them. Check first that the last server's
// pin was at least SESSION_MAX_AGE plus 30 days earlier, and that every site
// reads __Secure-vps_signed_out; if not, move the date.
func TestOldCookieNamesAreRemovedAfter30June2027(t *testing.T) {
	if time.Now().After(oldNamesEnd) {
		t.Fatal("the old session cookie and sign-out mark names were to be removed after 30 June 2027; see the comment on this test")
	}
}

// cookies is a request carrying the given cookies, in order.
func cookies(pairs ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for i := 0; i+1 < len(pairs); i += 2 {
		r.AddCookie(&http.Cookie{Name: pairs[i], Value: pairs[i+1]})
	}
	return r
}

const newSession = "__Secure-" + SessionCookie

// Under TLS a cookie under the old session name is read only when the
// request carries none under the new name, so a person signed in before the
// release stays signed in. The new name always wins, in either order, and
// two cookies by the name read are no session.
func TestSessionCookieNamesUnderTLS(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", true)
	if m.SessionName() != newSession {
		t.Fatalf("SessionName = %q", m.SessionName())
	}
	cases := []struct {
		what  string
		r     *http.Request
		token string // "" for no session
		one   bool   // HasOneSessionCookie
	}{
		{"the new name alone", cookies(newSession, "new"), "new", true},
		{"the old name alone, from the release before", cookies(SessionCookie, "old"), "old", true},
		{"both names, the old one first", cookies(SessionCookie, "planted", newSession, "new"), "new", true},
		{"both names, the new one first", cookies(newSession, "new", SessionCookie, "planted"), "new", true},
		{"both names holding one token", cookies(newSession, "same", SessionCookie, "same"), "same", true},
		{"two under the new name, one under the old", cookies(newSession, "a", newSession, "b", SessionCookie, "c"), "", false},
		{"two under the old name only", cookies(SessionCookie, "a", SessionCookie, "b"), "", false},
		{"two under the old name beside one under the new", cookies(SessionCookie, "a", newSession, "new", SessionCookie, "b"), "new", true},
		{"an empty cookie under the new name beside the old", cookies(newSession, "", SessionCookie, "old"), "", true},
		{"neither name", cookies("__Host-"+SessionCookie, "x", "other", "y"), "", false},
	}
	for _, c := range cases {
		token, ok := m.SessionToken(c.r)
		if token != c.token || ok != (c.token != "") {
			t.Errorf("%s: SessionToken = %q, %v; want %q", c.what, token, ok, c.token)
		}
		if got := m.HasOneSessionCookie(c.r); got != c.one {
			t.Errorf("%s: HasOneSessionCookie = %v, want %v", c.what, got, c.one)
		}
	}
}

// Without TLS there is one name, the plain one, and a cookie under the
// __Secure- name is no session.
func TestSessionCookieNameWithoutTLS(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", false)
	if m.SessionName() != SessionCookie {
		t.Fatalf("SessionName = %q", m.SessionName())
	}
	if tok, ok := m.SessionToken(cookies(SessionCookie, "plain")); !ok || tok != "plain" {
		t.Errorf("the plain name: %q, %v", tok, ok)
	}
	if tok, ok := m.SessionToken(cookies(newSession, "prefixed")); ok {
		t.Errorf("the __Secure- name was read without TLS: %q", tok)
	}
	if _, ok := m.SessionToken(cookies(SessionCookie, "a", SessionCookie, "b")); ok {
		t.Error("two plain cookies were read")
	}
}

// The sign-out mark is read under either name, and the latest wins.
func TestLatestSignedOutReadsBothNames(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", true)
	cases := []struct {
		r    *http.Request
		want int64
	}{
		{cookies(), 0},
		{cookies(SignedOutCookie, "100"), 100},
		{cookies("__Secure-"+SignedOutCookie, "200"), 200},
		{cookies("__Secure-"+SignedOutCookie, "200", SignedOutCookie, "300"), 300},
		{cookies(SignedOutCookie, "300", "__Secure-"+SignedOutCookie, "200", SignedOutCookie, "junk"), 300},
		{cookies("__Host-"+SignedOutCookie, "900"), 0},
	}
	for i, c := range cases {
		if got := m.LatestSignedOut(c.r); got != c.want {
			t.Errorf("case %d: LatestSignedOut = %d, want %d", i, got, c.want)
		}
	}
	plain := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", false)
	if got := plain.LatestSignedOut(cookies("__Secure-"+SignedOutCookie, "200", SignedOutCookie, "100")); got != 100 {
		t.Errorf("without TLS, LatestSignedOut = %d, want the plain name's 100", got)
	}
}
