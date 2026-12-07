package server

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// These tests withdraw ES256 from the algorithm policy (passkey.SetPolicy),
// as a later release would, and check that a passkey of a withdrawn
// algorithm counts as no passkey wherever the gateway decides what to offer.

// An administrator whose only admin passkey, on a phone, has a withdrawn
// algorithm is not asked for it at the door and is offered a new one after
// the code; with the algorithm restored the door is as it was.
func TestWithdrawnAdminPasskeyOnAPhoneIsNotUsable(t *testing.T) {
	srv, sender := pkServer(t, func(c *config.Config) { c.TOTPEnabled = true })
	codes := &doorCodes{secret: provisionTOTP(t, srv, "admin@example.com")}
	c := newClient(t, srv.Handler())
	_, offer := passDoor(t, c, sender, codes, phone)
	if rec := register(t, c, passkeytest.New(), offer.Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("admin register on a phone: %d", rec.Code)
	}
	if !srv.hasAdminPasskey(httptest.NewRequest(http.MethodGet, "/", nil), "admin@example.com") {
		t.Fatal("the admin passkey does not count before the withdrawal")
	}

	restore := passkey.SetPolicy()
	t.Cleanup(restore)
	if srv.hasAdminPasskey(httptest.NewRequest(http.MethodGet, "/", nil), "admin@example.com") {
		t.Error("an admin passkey of a withdrawn algorithm counts")
	}
	e := newClient(t, srv.Handler())
	door, rec := passDoor(t, e, sender, codes, phone)
	if strings.Contains(door, `action="/passkey/login"`) {
		t.Error("the door asks for an admin passkey of a withdrawn algorithm")
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "data-challenge=") {
		t.Errorf("the code at the door = %d, want the offer of a new admin passkey", rec.Code)
	}

	restore()
	k := newClient(t, srv.Handler())
	door, rec = passDoor(t, k, sender, codes, phone)
	if !strings.Contains(door, `action="/passkey/login"`) || rec.Code != http.StatusFound {
		t.Fatalf("with ES256 restored, the door = %d, want it to ask for the passkey and offer none", rec.Code)
	}
}

// A computer holding an admin passkey of a withdrawn algorithm is not asked
// for it at the door, and is offered its own again after the code.
func TestWithdrawnAdminPasskeyOnAComputerIsNotUsable(t *testing.T) {
	srv, sender := pkNetworkServer(t, func(c *config.Config) { c.TOTPEnabled = true })
	codes := &doorCodes{secret: provisionTOTP(t, srv, "admin@example.com")}
	c := newClient(t, srv.Handler())
	_, offer := passDoor(t, c, sender, codes, computer)
	a := passkeytest.NewComputer()
	if rec := registerFrom(t, c, a, offer.Body.String(), computer); rec.Code != http.StatusOK {
		t.Fatalf("admin register on a computer: %d", rec.Code)
	}
	allow := `data-allow="` + enc(a.ID) + `"`
	b := newClient(t, srv.Handler())
	b.cookies[passkeyHereCookie] = c.cookies[passkeyHereCookie]
	computerSignIn(t, b, sender, "admin@example.com")
	if door := html.UnescapeString(b.get("/totp", computer).Body.String()); !strings.Contains(door, allow) {
		t.Fatal("before the withdrawal, the door did not ask the computer for its admin passkey")
	}

	t.Cleanup(passkey.SetPolicy())
	if door := html.UnescapeString(b.get("/totp", computer).Body.String()); strings.Contains(door, allow) || strings.Contains(door, `action="/passkey/login"`) {
		t.Error("the door asks the computer for an admin passkey of a withdrawn algorithm")
	}
	_, rec := passDoor(t, b, sender, codes, computer)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `data-device="computer"`) {
		t.Errorf("the code at the door = %d, want the offer of a new admin passkey", rec.Code)
	}
}

// Registration's excludeCredentials leaves out a passkey of a withdrawn
// algorithm, so the device holding it may replace it.
func TestWithdrawnPasskeyIsNotExcluded(t *testing.T) {
	srv, sender := pkServer(t, nil)
	c := newClient(t, srv.Handler())
	a := passkeytest.New()
	if rec := register(t, c, a, phoneSignIn(t, c, sender, "user@example.com").Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("register: %d", rec.Code)
	}
	exclude := func() string {
		page := phoneSignIn(t, newClient(t, srv.Handler()), sender, "user@example.com").Body.String()
		m := regexp.MustCompile(`data-exclude="([^"]*)"`).FindStringSubmatch(page)
		if m == nil {
			t.Fatal("the offer has no data-exclude")
		}
		return m[1]
	}
	if got := exclude(); got != enc(a.ID) {
		t.Fatalf("excludeCredentials = %q, want the stored passkey", got)
	}
	restore := passkey.SetPolicy()
	t.Cleanup(restore)
	if got := exclude(); got != "" {
		t.Errorf("excludeCredentials = %q with ES256 withdrawn, want none", got)
	}
	restore()
	if got := exclude(); got != enc(a.ID) {
		t.Errorf("excludeCredentials = %q with ES256 restored, want the stored passkey", got)
	}
}

// A sign-in refused because the policy has withdrawn the passkey's algorithm
// is logged with its own outcome, apart from a bad signature; the page and
// the auth event, which the admin pages show, are those of a refused passkey.
func TestWithdrawnAlgorithmIsLoggedApart(t *testing.T) {
	srv, sender := pkServer(t, nil)
	c := newClient(t, srv.Handler())
	a := passkeytest.New()
	if rec := register(t, c, a, phoneSignIn(t, c, sender, "user@example.com").Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("register: %d", rec.Code)
	}
	logs := logsTo(t)
	outcomes := func() []string {
		t.Helper()
		var out []string
		for _, m := range logs.Records(t) {
			if m["msg"] == "passkey sign-in refused" {
				o, _ := m["outcome"].(string)
				out = append(out, o)
			}
		}
		logs.Reset()
		return out
	}

	// A bad signature: one bit of the signature changed.
	page := c.get("/login", phone).Body.String()
	as := a.SignIn(pkRPID, pkOrigin, attr(t, page, "challenge"))
	as.Signature[len(as.Signature)-1] ^= 1
	postAssertion(c, as.CredentialID, as.ClientDataJSON, as.AuthenticatorData, as.Signature, as.UserHandle)
	if got := outcomes(); len(got) != 1 || got[0] != store.AuthOutcomeBadPasskey {
		t.Fatalf("a bad signature logged %q, want %q", got, store.AuthOutcomeBadPasskey)
	}

	t.Cleanup(passkey.SetPolicy())
	p := newClient(t, srv.Handler())
	rec := signInWith(t, p, a)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "Your passkey could not be used to sign in.") {
		t.Fatalf("sign-in with a withdrawn algorithm: %d", rec.Code)
	}
	if got := outcomes(); len(got) != 1 || got[0] != store.AuthOutcomePasskeyAlgorithm {
		t.Fatalf("a withdrawn algorithm logged %q, want %q", got, store.AuthOutcomePasskeyAlgorithm)
	}
	events, err := listAuthEvents(context.Background(), srv.store, "user@example.com", 1)
	if err != nil || len(events) != 1 || events[0].EventType != store.AuthEventPasskey || events[0].Outcome != store.AuthOutcomeBadPasskey {
		t.Fatalf("the auth event = %+v, %v; want a refused passkey", events, err)
	}
}
