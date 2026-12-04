package server

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

func signedOutCookie(rec interface {
	Result() *http.Response
}) *http.Cookie {
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == "vps_signed_out" {
			return ck
		}
	}
	return nil
}

// Signing out marks the moment for the sites on the cookie domain, in a
// cookie their own script can read and that names nobody. No other response
// sets it.
func TestSignOutMarksTheMomentForTheSites(t *testing.T) {
	srv, sender := testServerWith(t, func(c *config.Config) { c.CookieInsecure = false })
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	if ck, ok := c.cookies["vps_signed_out"]; ok {
		t.Fatalf("signing in set the sign-out mark: %+v", ck)
	}
	before := time.Now().Add(-time.Second).Unix()
	rec := c.postForm("/logout", url.Values{})
	ck := signedOutCookie(rec)
	if ck == nil {
		t.Fatalf("sign-out set no mark: %q", rec.Header().Values("Set-Cookie"))
	}
	if ck.HttpOnly || !ck.Secure || ck.Path != "/" || ck.Domain != "example.com" || ck.SameSite != http.SameSiteLaxMode || ck.MaxAge != 2592000 {
		t.Errorf("mark = %+v, want readable by script, Secure, Path /, the cookie domain, Lax, 30 days", ck)
	}
	at, err := strconv.ParseInt(ck.Value, 10, 64)
	if err != nil || at < before || at > time.Now().Unix()+1 {
		t.Errorf("mark value %q, want the sign-out time in Unix seconds and nothing else", ck.Value)
	}
	for _, path := range []string{"/login", "/welcome", "/verify"} {
		if ck := signedOutCookie(c.get(path, nil)); ck != nil {
			t.Errorf("%s set the sign-out mark", path)
		}
	}
}
