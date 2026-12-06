package session

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// cookieShape is a Set-Cookie header with its value replaced by V when it is
// not empty, so a table can name every attribute exactly.
func cookieShape(h string) string {
	name, rest, _ := strings.Cut(h, "=")
	value, attrs, _ := strings.Cut(rest, ";")
	if value != "" {
		value = "V"
	}
	return name + "=" + value + ";" + regexp.MustCompile(`Expires=[^;]*`).ReplaceAllString(attrs, "Expires=E")
}

// cookieShapes runs write on a fresh response and returns its cookies' shapes.
func cookieShapes(write func(http.ResponseWriter)) string {
	rec := httptest.NewRecorder()
	write(rec)
	var out []string
	for _, h := range rec.Header().Values("Set-Cookie") {
		out = append(out, cookieShape(h))
	}
	return strings.Join(out, " | ")
}

// Every cookie the session package writes keeps exactly its name and
// attributes, under TLS and without it.
func TestEveryCookieKeepsItsNameAndAttributes(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	r := httptest.NewRequest("GET", "https://auth.example.com/", nil)
	for _, secure := range []bool{true, false} {
		m := NewManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour, time.Minute, "example.com", secure)
		cases := []struct {
			name  string
			write func(http.ResponseWriter)
		}{
			{"state", func(w http.ResponseWriter) { _ = m.SetState(w, State{Email: "a@example.com"}, 10*time.Minute, now) }},
			{"state cleared", m.ClearState},
			{"offer", func(w http.ResponseWriter) { _ = m.SetOffer(w, Offer{CodeID: 1}, 5*time.Minute, now) }},
			{"offer cleared", m.ClearOffer},
			{"csrf", func(w http.ResponseWriter) { _, _ = m.EnsureCSRF(w, r, 12*time.Hour, now) }},
			{"passkey sign-in challenge", func(w http.ResponseWriter) {
				_ = m.SetPasskeyChallenge(w, false, PasskeyChallenge{Challenge: []byte("c")}, 5*time.Minute, now)
			}},
			{"passkey sign-in challenge cleared", func(w http.ResponseWriter) { m.ClearPasskeyChallenge(w, false) }},
			{"passkey register challenge", func(w http.ResponseWriter) {
				_ = m.SetPasskeyChallenge(w, true, PasskeyChallenge{Challenge: []byte("c")}, 5*time.Minute, now)
			}},
			{"passkey register challenge cleared", func(w http.ResponseWriter) { m.ClearPasskeyChallenge(w, true) }},
			{"session", func(w http.ResponseWriter) { m.SetSession(w, "token", now.Add(time.Hour), now) }},
			{"session for a guard", func(w http.ResponseWriter) {
				m.SetSession(w, "token", now.Add(time.Hour), now)
				m.OneSessionCookie(w)
			}},
			{"session cleared", m.ClearSession},
			{"signed out", func(w http.ResponseWriter) { m.MarkSignedOut(w, now) }},
		}
		for _, c := range cases {
			got := cookieShapes(c.write)
			want := wantCookieShapes[secure][c.name]
			if got != want {
				t.Errorf("secure=%v %s:\n got %q\nwant %q", secure, c.name, got, want)
			}
		}
	}
}

var wantCookieShapes = map[bool]map[string]string{
	true: {
		"state":                              "__Host-vps_auth_state=V; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax",
		"state cleared":                      "__Host-vps_auth_state=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax | vps_auth_state=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
		"offer":                              "__Host-vps_auth_bg_offer=V; Path=/; Max-Age=300; HttpOnly; Secure; SameSite=Lax",
		"offer cleared":                      "__Host-vps_auth_bg_offer=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax | vps_auth_bg_offer=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
		"csrf":                               "__Host-vps_auth_csrf=V; Path=/; Max-Age=43200; HttpOnly; Secure; SameSite=Lax",
		"passkey sign-in challenge":          "__Host-vps_auth_pk_login=V; Path=/; Max-Age=300; HttpOnly; Secure; SameSite=Lax",
		"passkey sign-in challenge cleared":  "__Host-vps_auth_pk_login=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
		"passkey register challenge":         "__Host-vps_auth_pk_reg=V; Path=/; Max-Age=300; HttpOnly; Secure; SameSite=Lax",
		"passkey register challenge cleared": "__Host-vps_auth_pk_reg=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
		// Until 5 April 2027 the old session name is expired beside the
		// new one, except in a 2xx answer to a guard, and the sign-out mark
		// is also set under its old name.
		"session":             "__Secure-vps_auth_session=V; Path=/; Domain=example.com; Max-Age=3600; HttpOnly; Secure; SameSite=Lax | vps_auth_session=; Path=/; Domain=example.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
		"session for a guard": "__Secure-vps_auth_session=V; Path=/; Domain=example.com; Max-Age=3600; HttpOnly; Secure; SameSite=Lax",
		"session cleared":     "__Secure-vps_auth_session=; Path=/; Domain=example.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax | vps_auth_session=; Path=/; Domain=example.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
		"signed out":          "__Secure-vps_signed_out=V; Path=/; Domain=example.com; Max-Age=2592000; Secure; SameSite=Lax | vps_signed_out=V; Path=/; Domain=example.com; Max-Age=2592000; Secure; SameSite=Lax",
	},
	false: {
		"state":                              "vps_auth_state=V; Path=/; Max-Age=600; HttpOnly; SameSite=Lax",
		"state cleared":                      "vps_auth_state=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
		"offer":                              "vps_auth_bg_offer=V; Path=/; Max-Age=300; HttpOnly; SameSite=Lax",
		"offer cleared":                      "vps_auth_bg_offer=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
		"csrf":                               "vps_auth_csrf=V; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax",
		"passkey sign-in challenge":          "vps_auth_pk_login=V; Path=/; Max-Age=300; HttpOnly; SameSite=Lax",
		"passkey sign-in challenge cleared":  "vps_auth_pk_login=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
		"passkey register challenge":         "vps_auth_pk_reg=V; Path=/; Max-Age=300; HttpOnly; SameSite=Lax",
		"passkey register challenge cleared": "vps_auth_pk_reg=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
		"session":                            "vps_auth_session=V; Path=/; Domain=example.com; Max-Age=3600; HttpOnly; SameSite=Lax",
		"session for a guard":                "vps_auth_session=V; Path=/; Domain=example.com; Max-Age=3600; HttpOnly; SameSite=Lax",
		"session cleared":                    "vps_auth_session=; Path=/; Domain=example.com; Max-Age=0; HttpOnly; SameSite=Lax",
		"signed out":                         "vps_signed_out=V; Path=/; Domain=example.com; Max-Age=2592000; SameSite=Lax",
	},
}
