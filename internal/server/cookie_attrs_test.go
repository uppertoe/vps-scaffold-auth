package server

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// serverCookieShapes runs write on a fresh response and returns its cookies,
// each with a non-empty value replaced by V and any Expires by E.
func serverCookieShapes(write func(http.ResponseWriter)) string {
	rec := httptest.NewRecorder()
	write(rec)
	var out []string
	for _, h := range rec.Header().Values("Set-Cookie") {
		name, rest, _ := strings.Cut(h, "=")
		value, attrs, _ := strings.Cut(rest, ";")
		if value != "" {
			value = "V"
		}
		out = append(out, name+"="+value+";"+regexp.MustCompile(`Expires=[^;]*`).ReplaceAllString(attrs, "Expires=E"))
	}
	return strings.Join(out, " | ")
}

// Every host-only cookie the server writes itself keeps exactly its name and
// attributes, under TLS and without it. With the session package's table,
// this is every cookie the gateway sets. The session package's cookies are
// in TestEveryCookieKeepsItsNameAndAttributes there.
func TestEveryServerCookieKeepsItsNameAndAttributes(t *testing.T) {
	srv, _ := testServer(t)
	now := time.Unix(1_800_000_000, 0)
	for _, insecure := range []bool{false, true} {
		srv.cfg.CookieInsecure = insecure
		withCookie := func(name, value string) *http.Request {
			r := httptest.NewRequest("GET", "https://auth.example.com/admin/", nil)
			r.AddCookie(&http.Cookie{Name: name, Value: value})
			return r
		}
		cases := []struct {
			name  string
			write func(http.ResponseWriter)
		}{
			{"admin notice", func(w http.ResponseWriter) {
				srv.redirectDone(w, httptest.NewRequest("POST", "/admin/groups", nil), "/admin/groups", "added", "")
			}},
			{"admin notice cleared", srv.clearNotice},
			{"passkeys here", func(w http.ResponseWriter) { srv.setPasskeysHere(w, []string{"AAAA"}) }},
			{"passkeys here cleared", func(w http.ResponseWriter) { srv.setPasskeysHere(w, nil) }},
			{"passkey forget", func(w http.ResponseWriter) { srv.setPasskeyForget(w, []byte("id")) }},
			{"passkey forget taken", func(w http.ResponseWriter) {
				srv.takePasskeyForget(w, withCookie(srv.passkeyForgetName(), "aWQ"))
			}},
			{"known device", func(w http.ResponseWriter) {
				srv.rememberKnownDevice(w, httptest.NewRequest("GET", "/", nil), "a@example.com", now)
			}},
			{"seen browser", func(w http.ResponseWriter) {
				srv.rememberSeenBrowser(w, httptest.NewRequest("GET", "/", nil), "a@example.com")
			}},
		}
		for _, c := range cases {
			got := serverCookieShapes(c.write)
			if want := wantServerCookieShapes[!insecure][c.name]; got != want {
				t.Errorf("secure=%v %s:\n got %q\nwant %q", !insecure, c.name, got, want)
			}
		}
	}
}

var wantServerCookieShapes = map[bool]map[string]string{
	true: {
		"admin notice":          "__Host-admin_notice=V; Path=/; Max-Age=30; HttpOnly; Secure; SameSite=Strict",
		"admin notice cleared":  "__Host-admin_notice=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict",
		"passkeys here":         "__Host-vps_auth_pk_here=V; Path=/; Max-Age=34560000; HttpOnly; Secure; SameSite=Lax",
		"passkeys here cleared": "__Host-vps_auth_pk_here=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
		"passkey forget":        "__Host-vps_auth_pk_forget=V; Path=/; Max-Age=300; HttpOnly; Secure; SameSite=Lax",
		"passkey forget taken":  "__Host-vps_auth_pk_forget=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
		"known device":          "__Host-vps_auth_device=V; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax",
		"seen browser":          "__Host-vps_auth_seen=V; Path=/; Max-Age=34560000; HttpOnly; Secure; SameSite=Lax",
	},
	false: {
		"admin notice":          "admin_notice=V; Path=/; Max-Age=30; HttpOnly; SameSite=Strict",
		"admin notice cleared":  "admin_notice=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict",
		"passkeys here":         "vps_auth_pk_here=V; Path=/; Max-Age=34560000; HttpOnly; SameSite=Lax",
		"passkeys here cleared": "vps_auth_pk_here=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
		"passkey forget":        "vps_auth_pk_forget=V; Path=/; Max-Age=300; HttpOnly; SameSite=Lax",
		"passkey forget taken":  "vps_auth_pk_forget=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax",
		"known device":          "vps_auth_device=V; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax",
		"seen browser":          "vps_auth_seen=V; Path=/; Max-Age=34560000; HttpOnly; SameSite=Lax",
	},
}
