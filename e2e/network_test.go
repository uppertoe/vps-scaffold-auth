//go:build e2e

package e2e

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

// networkPass reports whether scripts/e2e.sh is running its network pass, in
// which NETWORK_RANGES holds every IPv4 address, so that each test client is
// inside the network. TestChain runs in the main pass only, because on a
// network the admin door offers no passkey.
func networkPass() bool { return os.Getenv("E2E_NETWORK_RANGES") != "" }

// The static gates with a network that holds the warehouse's User role: the role
// gate admits a visitor with no session as a network reader, and the person
// gate admits only a person who holds the role themselves.
func TestNetworkGates(t *testing.T) {
	if !networkPass() {
		t.Skip("runs in the network pass only")
	}
	boss := newBrowser(t)
	setUpAtDoor(t, boss, "boss@admins.example", os.Getenv("E2E_TOTP_SETUP_CODE"))
	csrf := hidden(boss.get(authHost+"/admin/groups/new", nil).body).Get("csrf")
	if csrf == "" {
		t.Fatal("no form token on the new-group page")
	}
	admin := func(path string, form url.Values) {
		t.Helper()
		form.Set("csrf", csrf)
		r := boss.do(http.MethodPost, authHost+path, form, map[string]string{"Origin": authHost, "Sec-Fetch-Site": "same-origin"})
		if r.status >= 400 {
			t.Fatalf("%s: %d: %.300s", path, r.status, r.body)
		}
	}
	admin("/admin/groups", url.Values{"from": {"new"}, "kind": {"domain"}, "label": {"Department"}, "domains": {"example.org"}})
	admin("/admin/apps/e2e-app/save", url.Values{"c": {"give|user|domain_group|department|0"}})
	admin("/admin/apps/e2e-open/save", url.Values{"c": {"give|user|guests||0"}})
	admin("/admin/apps/e2e-warehouse/save", url.Values{"c": {"give|user|network|org|0"}})

	t.Run("a visitor with no session is a network reader at the role gate, and is sent to sign in at the person gate", func(t *testing.T) {
		r := newBrowser(t).get("https://warehousestatic."+domain+"/", map[string]string{"X-Reader": "person"})
		if got := r.header.Values("X-Reader"); r.status != http.StatusOK || len(got) != 1 || got[0] != "network" {
			t.Errorf("role gate inside the network: %d, X-Reader %q, want 200 and exactly [network]", r.status, got)
		}
		if r := newBrowser(t).get("https://warehouseperson."+domain+"/", nil); !strings.HasPrefix(r.location(), authHost+"/login?") {
			t.Errorf("person gate inside the network: %d to %q, want sign-in", r.status, r.location())
		}
	})

	t.Run("a network reader reaches the app with an assertion that names nobody", func(t *testing.T) {
		h := appSees(t, newBrowser(t).get("https://warehouse."+domain+"/home", withUnderscores(map[string]string{
			"Remote-User": "boss@admins.example", "Remote-Assertion": forgedAssertion, "Remote-Assertion-ML-DSA-87": forgedMLDSAAssertion,
		})))
		if h.Get("Remote-User") != "" || h.Get("Remote-Roles") != "user" {
			t.Errorf("a network reader at the app: Remote-User %q, Remote-Roles %q", h.Get("Remote-User"), h.Get("Remote-Roles"))
		}
		appGotAssertion(t, "a network reader, with forged headers", h, "e2e-warehouse", "network")
	})

	t.Run("a client cannot ask the role gate for a person", func(t *testing.T) {
		// Every guard deletes a client's X-Auth-Require, so the role gate
		// still admits the network; a client's own copy would have closed it.
		r := newBrowser(t).get("https://warehousestatic."+domain+"/", map[string]string{"X-Auth-Require": "person"})
		if r.status != http.StatusOK {
			t.Errorf("role gate inside the network with a client's X-Auth-Require: %d to %q, want 200", r.status, r.location())
		}
	})

	t.Run("a guest inside the network is refused by the person gate", func(t *testing.T) {
		guest := newBrowser(t)
		guest.signIn("https://open."+domain+"/", "stranger@visitors.example")
		if r := guest.get("https://warehouseperson."+domain+"/", nil); !strings.HasPrefix(r.location(), authHost+"/denied?") {
			t.Errorf("a guest at the person gate: %d to %q, want no access", r.status, r.location())
		}
	})

	staff := newBrowser(t)
	staff.signIn("https://app."+domain+"/", "alice@example.org")
	t.Run("staff who hold the role only through the network are refused by the person gate", func(t *testing.T) {
		if r := staff.get("https://warehouseperson."+domain+"/", nil); !strings.HasPrefix(r.location(), authHost+"/denied?") {
			t.Errorf("staff without the role at the person gate: %d to %q, want no access", r.status, r.location())
		}
	})

	t.Run("staff who hold the role themselves pass the person gate as a person", func(t *testing.T) {
		admin("/admin/apps/e2e-warehouse/save", url.Values{"c": {"give|user|domain_group|department|0"}})
		r := staff.get("https://warehouseperson."+domain+"/", nil)
		if got := r.header.Values("X-Reader"); r.status != http.StatusOK || len(got) != 1 || got[0] != "person" {
			t.Errorf("staff with the role at the person gate: %d to %q, X-Reader %q, want 200 and exactly [person]", r.status, r.location(), got)
		}
	})
}
