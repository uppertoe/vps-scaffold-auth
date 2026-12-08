package server

import (
	"net/http"
	"net/url"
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
	srv, _ := rolesServer(t, "rdh=10.0.0.0/8")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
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
	srv, sender := rolesServer(t, "rdh=10.0.0.0/8")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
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
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "")
	_, token := newWarehouseCard(t, srv, admin, "Desk 21", "user", "/home")
	c := newClient(t, srv.Handler())
	c.scan(token)
	if rec := c.get("/verify", warehouseGuard("")); rec.Code != http.StatusOK {
		t.Fatalf("ordinary guard with a User card = %d, want 200", rec.Code)
	}
	wantDenied(t, "person guard with a User card", c.get("/verify", personGuard("warehouse", "")))
}

// A card scanned inside a network that holds the User role is refused by the
// person guard too: the card's fallback to the network does not apply.
func TestPersonGuardRefusesACardInsideANetwork(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "RDH=10.0.0.0/8")
	mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	_, token := newWarehouseCard(t, srv, admin, "Desk 22", "emergency", "/emergency/start")
	c := newClient(t, srv.Handler())
	c.scan(token)
	wantDenied(t, "person guard with an Emergency card inside the network", c.get("/verify", personGuard("warehouse", "")))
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
	srv, sender := rolesServer(t, "rdh=10.0.0.0/8")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	wantReader(t, "no session inside the network", newClient(t, srv.Handler()).get("/verify", roleGuard("nd", "")), "network")
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	wantReader(t, "a person", c.get("/verify", roleGuard("nd", "")), "person")
	wantReader(t, "a person through the person guard", c.get("/verify", personGuard("nd", "")), "person")
}

// A card is a card in its own app, and is answered as the network it is
// inside in any other app.
func TestVerifyNamesACardReader(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "RDH=10.0.0.0/8")
	srv.appRoles = roles.ParseManifest(strings.NewReader(testCardRoleManifest+"nd\tuser\tUser\tnd.{$DOMAIN}\n"), "example.com", nil)
	srv.forgetRoles()
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	_, token := newWarehouseCard(t, srv, admin, "Desk 23", "user", "/home")
	c := newClient(t, srv.Handler())
	c.scan(token)
	wantReader(t, "a card in its own app", c.get("/verify", warehouseGuard("")), "card")
	wantReader(t, "a card in another app, inside its network", c.get("/verify", roleGuard("nd", "")), "network")
	wantDenied(t, "a card in another app, person guard", c.get("/verify", personGuard("nd", "")))
}

// The person guard judges a signed-in person by what they hold themselves: a
// role given to the network they are inside does not count.
func TestPersonGuardIgnoresTheNetworkForASession(t *testing.T) {
	srv, sender := rolesServer(t, "rdh=10.0.0.0/8")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignGuests})
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})

	guest := newClient(t, srv.Handler()) // inside the network
	loginAs(t, guest, sender, "stranger@gmail.com", url.Values{"rd": {"https://caffeine.example.com/"}})
	if rec := guest.get("/verify", roleGuard("nd", "")); rec.Code != http.StatusOK {
		t.Fatalf("a guest inside the network at the ordinary guard = %d, want 200", rec.Code)
	}
	wantDenied(t, "a guest inside the network at the person guard", guest.get("/verify", personGuard("nd", "")))

	staff := newClient(t, srv.Handler())
	loginAs(t, staff, sender, "user@example.com", nil)
	wantDenied(t, "staff holding the role only by the network, at the person guard", staff.get("/verify", personGuard("nd", "")))

	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	wantReader(t, "staff holding the role by their own assignment, at the person guard", staff.get("/verify", personGuard("nd", "")), "person")
}

// A card refused by the person guard is told the page needs a sign-in, not
// that the card opens another app; the page still offers sign-in.
func TestPersonGuardTellsACardToSignIn(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "")
	_, token := newWarehouseCard(t, srv, admin, "Desk 24", "user", "/home")
	c := newClient(t, srv.Handler())
	c.scan(token)
	loc := c.get("/verify", personGuard("warehouse", "")).Header().Get("Location")
	u, err := url.Parse(loc)
	if err != nil || u.Path != "/denied" || u.Query().Get("rp") != "1" {
		t.Fatalf("person guard with a card sent it to %q, want /denied marked rp=1", loc)
	}
	body := c.get(u.RequestURI(), nil).Body.String()
	if !strings.Contains(body, "This page needs you to sign in. A break-glass card cannot open it.") || !strings.Contains(body, "/login?rd=") {
		t.Errorf("the denial page for a card at a person guard: %.400s", body)
	}
	// The ordinary denial of a card in its own app is unchanged.
	other := c.get(strings.Replace(u.RequestURI(), "&rp=1", "", 1), nil).Body.String()
	if strings.Contains(other, "A break-glass card cannot open it.") {
		t.Error("the person guard's line shows without its mark")
	}
}
