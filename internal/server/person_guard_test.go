package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// personGuard is the headers the person guard (role_gate_person) sends.
func personGuard(app, role string) map[string]string {
	h := roleGuard(app, role)
	h["X-Auth-Require"] = "person"
	return h
}

func wantLogin(t *testing.T, what string, rec interface {
	Result() *http.Response
}) {
	t.Helper()
	res := rec.Result()
	if res.StatusCode != http.StatusFound || !strings.Contains(res.Header.Get("Location"), "/login?rd=") {
		t.Errorf("%s: status %d to %q, want a redirect to /login", what, res.StatusCode, res.Header.Get("Location"))
	}
}

// A network that holds the app's User role admits a request with no session
// through the ordinary guard, never through the person guard, which sends it
// to sign in. A value other than "person" is ignored.
func TestPersonGuardIsNotAnsweredByANetwork(t *testing.T) {
	srv, _ := rolesServer(t, "rch=10.0.0.0/8")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rch"})
	c := newClient(t, srv.Handler()) // connects from 10.0.0.1, inside the network
	if rec := c.get("/verify", roleGuard("nd", "")); rec.Code != http.StatusOK {
		t.Fatalf("ordinary guard inside the network = %d, want 200", rec.Code)
	}
	wantLogin(t, "person guard inside the network", c.get("/verify", personGuard("nd", "")))
	for _, v := range []string{"Person", "yes", "person ", ""} {
		h := roleGuard("nd", "")
		h["X-Auth-Require"] = v
		if rec := c.get("/verify", h); rec.Code != http.StatusOK {
			t.Errorf("X-Auth-Require %q inside the network = %d, want 200 (ignored)", v, rec.Code)
		}
	}
}

// A person signed in as themselves passes the person guard exactly as the
// ordinary guard, inside or outside a network.
func TestPersonGuardAdmitsAPerson(t *testing.T) {
	srv, sender := rolesServer(t, "rch=10.0.0.0/8")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rch"})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	rec := c.get("/verify", personGuard("nd", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("person guard, signed in = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Remote-User"); got != "user@example.com" {
		t.Errorf("Remote-User = %q", got)
	}
}

// A break-glass card is refused by the person guard and sent to the denial
// page, which offers sign-in; the ordinary guard still admits it.
func TestPersonGuardRefusesACard(t *testing.T) {
	srv, _, admin := cardRolesAdmin(t, "")
	_, token := newWardCard(t, srv, admin, "Bed 21", "user", "/home")
	c := newClient(t, srv.Handler())
	c.scan(token)
	if rec := c.get("/verify", wardGuard("")); rec.Code != http.StatusOK {
		t.Fatalf("ordinary guard with a User card = %d, want 200", rec.Code)
	}
	wantDenied(t, "person guard with a User card", c.get("/verify", personGuard("ward", "")))
}

// A card scanned inside a network that holds the User role is refused by the
// person guard too: the card's fallback to the network does not apply.
func TestPersonGuardRefusesACardInsideANetwork(t *testing.T) {
	srv, _, admin := cardRolesAdmin(t, "RCH=10.0.0.0/8")
	mustAssign(t, srv, store.RoleAssignment{App: "ward", Role: "user", Kind: store.AssignNetwork, Ref: "rch"})
	_, token := newWardCard(t, srv, admin, "Bed 22", "emergency", "/emergency/start")
	c := newClient(t, srv.Handler())
	c.scan(token)
	wantDenied(t, "person guard with an Emergency card inside the network", c.get("/verify", personGuard("ward", "")))
}

func wantReader(t *testing.T, what string, rec interface {
	Result() *http.Response
}, want string) {
	t.Helper()
	res := rec.Result()
	if res.StatusCode != http.StatusOK {
		t.Errorf("%s: status %d, want 200", what, res.StatusCode)
		return
	}
	if got := res.Header.Values("Remote-Reader"); len(got) != 1 || got[0] != want {
		t.Errorf("%s: Remote-Reader %q, want exactly %q", what, got, want)
	}
}

// Every admission says which kind of reader it admitted, and nothing else
// about them.
func TestVerifyNamesTheKindOfReader(t *testing.T) {
	srv, sender := rolesServer(t, "rch=10.0.0.0/8")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rch"})
	wantReader(t, "no session inside the network", newClient(t, srv.Handler()).get("/verify", roleGuard("nd", "")), "network")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	wantReader(t, "a person", c.get("/verify", roleGuard("nd", "")), "person")
	wantReader(t, "a person through the person guard", c.get("/verify", personGuard("nd", "")), "person")
}

// A card is a card in its own app, and is answered as the network it is
// inside in any other app.
func TestVerifyNamesACardReader(t *testing.T) {
	srv, _, admin := cardRolesAdmin(t, "RCH=10.0.0.0/8")
	srv.appRoles = roles.ParseManifest(strings.NewReader(testCardRoleManifest+"nd\tuser\tUser\tnd.{$DOMAIN}\n"), "example.com", nil)
	srv.forgetRoles()
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rch"})
	_, token := newWardCard(t, srv, admin, "Bed 23", "user", "/home")
	c := newClient(t, srv.Handler())
	c.scan(token)
	wantReader(t, "a card in its own app", c.get("/verify", wardGuard("")), "card")
	wantReader(t, "a card in another app, inside its network", c.get("/verify", roleGuard("nd", "")), "network")
	wantDenied(t, "a card in another app, person guard", c.get("/verify", personGuard("nd", "")))
}
