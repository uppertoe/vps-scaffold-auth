//go:build e2e

package e2e

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

// TestZAPSessions prepares the signed-in sessions the authenticated ZAP scan
// uses (scripts/zap.sh, security/zap/af-plan.yaml). It runs only when
// E2E_ZAP_SESSIONS names a file, on a fresh stack: the first administrator
// sets up an authenticator at the door, gives the staff app's User role to
// the example.org domain group, and a member of staff signs in to the app.
// The file receives each browser's Cookie header, one KEY=value line each,
// which scripts/zap.sh writes into its copy of the plan:
//
//	ZAP_ADMIN_COOKIE  the administrator's cookies for auth.e2e.test, with
//	                  the admin step taken and the form-token cookie set
//	ZAP_STAFF_COOKIE  the member of staff's cookies for app.e2e.test
func TestZAPSessions(t *testing.T) {
	out := os.Getenv("E2E_ZAP_SESSIONS")
	if out == "" {
		t.Skip("E2E_ZAP_SESSIONS is not set; scripts/zap.sh sets it")
	}

	boss := newBrowser(t)
	setUpAtDoor(t, boss, "boss@admins.example", os.Getenv("E2E_TOTP_SETUP_CODE"))

	page := boss.get(authHost+"/admin/groups/new", nil)
	csrf := hidden(page.body).Get("csrf")
	if csrf == "" {
		t.Fatalf("no form token on the new-group page (%d)", page.status)
	}
	admin := func(path string, form url.Values) reply {
		form.Set("csrf", csrf)
		return boss.do(http.MethodPost, authHost+path, form, map[string]string{"Origin": authHost, "Sec-Fetch-Site": "same-origin"})
	}
	if r := admin("/admin/groups", url.Values{"from": {"new"}, "kind": {"domain"}, "label": {"Department"}, "domains": {"example.org"}}); r.status >= 400 {
		t.Fatalf("create the domain group: %d: %.300s", r.status, r.body)
	}
	if r := admin("/admin/apps/e2e-app/save", url.Values{"c": {"give|user|domain_group|department|0"}}); r.status != http.StatusFound {
		t.Fatalf("give the staff app's User role: %d: %.300s", r.status, r.body)
	}
	if r := boss.get(authHost+"/admin/", nil); r.status != http.StatusOK {
		t.Fatalf("the admin pages: %d", r.status)
	}

	staff := newBrowser(t)
	if final := staff.signIn("https://app."+domain+"/", "alice@example.org"); final.location() != "https://app."+domain+"/" {
		t.Fatalf("staff sign-in landed on %q", final.location())
	}
	if r := staff.get("https://app."+domain+"/", nil); r.status != http.StatusOK {
		t.Fatalf("the staff app after sign-in: %d", r.status)
	}

	lines := "ZAP_ADMIN_COOKIE=" + cookieHeader(boss, "auth."+domain) + "\n" +
		"ZAP_STAFF_COOKIE=" + cookieHeader(staff, "app."+domain) + "\n"
	if err := os.WriteFile(out, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
}

// cookieHeader is the Cookie header the browser would send to host.
func cookieHeader(b *browser, host string) string {
	u, _ := url.Parse("https://" + host + "/")
	var parts []string
	for _, c := range b.jar.Cookies(u) {
		parts = append(parts, c.Name+"="+c.Value)
	}
	if len(parts) == 0 {
		b.t.Fatalf("no cookies for %s", host)
	}
	return strings.Join(parts, "; ")
}
