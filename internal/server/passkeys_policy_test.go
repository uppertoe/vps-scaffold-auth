package server

import (
	"context"
	"fmt"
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

// These tests store passkeys whose algorithm the policy does not list, as a
// database would hold them after a release withdrew that algorithm, and check
// that such a passkey counts as no passkey wherever the gateway decides what
// to offer. ES256 (-7) is the control: the same passkey with it is usable.

// policyAlgs are the stored algorithms each test runs with: ES256, which the
// policy lists, and two it does not.
var policyAlgs = []int{passkey.AlgES256, -8, -257}

// storeAlgPasskey stores a passkey of alg for email, with a key that is never
// checked, and returns its credential ID.
func storeAlgPasskey(t *testing.T, srv *Server, email string, alg int, adminGrade bool, device string) []byte {
	t.Helper()
	id := []byte(fmt.Sprintf("cred-%s-%d", email, alg))
	if _, err := srv.store.CreatePasskey(context.Background(), store.Passkey{
		Email: email, CredentialID: id, Alg: alg, PublicKey: []byte("key"), UserHandle: []byte("handle"),
		Label: "Device", AdminGrade: adminGrade, Device: device, CreatedAt: srv.now(),
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// An administrator whose only admin passkey, on a phone, has an algorithm
// outside the policy is not asked for it at the door, it is not counted as an
// admin passkey, and a new one is offered after the code.
func TestUnlistedAdminPasskeyOnAPhoneIsNotUsable(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	for _, alg := range policyAlgs {
		t.Run(fmt.Sprint(alg), func(t *testing.T) {
			usable := passkey.Allowed(alg)
			srv, sender := pkServer(t, func(c *config.Config) { c.TOTPEnabled = true })
			codes := &doorCodes{secret: provisionTOTP(t, srv, "admin@example.com")}
			storeAlgPasskey(t, srv, "admin@example.com", alg, true, store.DevicePhone)
			if got := srv.hasAdminPasskey(httptest.NewRequest(http.MethodGet, "/", nil), "admin@example.com"); got != usable {
				t.Errorf("hasAdminPasskey = %v, want %v", got, usable)
			}
			door, rec := passDoor(t, newClient(t, srv.Handler()), sender, codes, phone)
			if asked := strings.Contains(door, `action="/passkey/login"`); asked != usable {
				t.Errorf("the door asks for the admin passkey: %v, want %v", asked, usable)
			}
			offered := rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "data-challenge=")
			if offered == usable {
				t.Errorf("the code at the door = %d, offered a new admin passkey: %v, want %v", rec.Code, offered, !usable)
			}
		})
	}
}

// A computer holding an admin passkey whose algorithm is outside the policy
// is not asked for it at the door, and is offered its own after the code.
func TestUnlistedAdminPasskeyOnAComputerIsNotUsable(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	for _, alg := range policyAlgs {
		t.Run(fmt.Sprint(alg), func(t *testing.T) {
			usable := passkey.Allowed(alg)
			srv, sender := pkNetworkServer(t, func(c *config.Config) { c.TOTPEnabled = true })
			codes := &doorCodes{secret: provisionTOTP(t, srv, "admin@example.com")}
			id := storeAlgPasskey(t, srv, "admin@example.com", alg, true, store.DeviceComputer)
			b := newClient(t, srv.Handler())
			b.cookies[passkeyHereCookie] = &http.Cookie{Name: srv.passkeyHereName(), Value: enc(id)}
			computerSignIn(t, b, sender, "admin@example.com")
			door := html.UnescapeString(b.get("/totp", computer).Body.String())
			if asked := strings.Contains(door, `data-allow="`+enc(id)+`"`); asked != usable {
				t.Errorf("the door asks the computer for its admin passkey: %v, want %v", asked, usable)
			}
			_, rec := passDoor(t, b, sender, codes, computer)
			offered := rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), `data-device="computer"`)
			if offered == usable {
				t.Errorf("the code at the door = %d, offered a new admin passkey: %v, want %v", rec.Code, offered, !usable)
			}
		})
	}
}

// Registration's excludeCredentials leaves out a passkey whose algorithm is
// outside the policy, so the device holding it may replace it.
func TestUnlistedPasskeyIsNotExcluded(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	for _, alg := range policyAlgs {
		t.Run(fmt.Sprint(alg), func(t *testing.T) {
			srv, sender := pkServer(t, nil)
			id := storeAlgPasskey(t, srv, "user@example.com", alg, false, store.DevicePhone)
			page := phoneSignIn(t, newClient(t, srv.Handler()), sender, "user@example.com").Body.String()
			m := regexp.MustCompile(`data-exclude="([^"]*)"`).FindStringSubmatch(page)
			if m == nil {
				t.Fatal("the offer has no data-exclude")
			}
			want := ""
			if passkey.Allowed(alg) {
				want = enc(id)
			}
			if m[1] != want {
				t.Errorf("excludeCredentials = %q, want %q", m[1], want)
			}
		})
	}
}

// A sign-in refused because the passkey's algorithm is outside the policy is
// logged with its own outcome, apart from a bad signature; the page and the
// auth event, which the admin pages show, are those of a refused passkey.
func TestUnlistedAlgorithmIsLoggedApart(t *testing.T) {
	// Standard build only: passkeys are closed in the demonstration build.
	standardOnly(t)
	for _, tc := range []struct {
		alg     int
		badSig  bool
		outcome string
	}{
		{passkey.AlgES256, true, store.AuthOutcomeBadPasskey},
		{-8, false, store.AuthOutcomePasskeyAlgorithm},
		{-257, false, store.AuthOutcomePasskeyAlgorithm},
	} {
		t.Run(fmt.Sprint(tc.alg), func(t *testing.T) {
			srv, _ := pkServer(t, nil)
			if _, err := srv.store.CreatePasskey(context.Background(), store.Passkey{
				Email:        "user@example.com",
				CredentialID: passkeytest.Unhex(passkeytest.StoredCredentialIDHex),
				Alg:          tc.alg,
				PublicKey:    passkeytest.Unhex(passkeytest.StoredSPKIHex),
				UserHandle:   passkeytest.Unhex(passkeytest.StoredUserHandleHex),
				Label:        "iPhone",
				CreatedAt:    srv.now(),
			}); err != nil {
				t.Fatal(err)
			}
			logs := logsTo(t)
			c := newClient(t, srv.Handler())
			page := c.get("/login", phone).Body.String()
			as := passkeytest.Stored().SignIn(pkRPID, pkOrigin, attr(t, page, "challenge"))
			if tc.badSig {
				as.Signature[len(as.Signature)-1] ^= 1
			}
			rec := postAssertion(c, as.CredentialID, as.ClientDataJSON, as.AuthenticatorData, as.Signature, as.UserHandle)
			if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "Your passkey could not be used to sign in.") {
				t.Fatalf("sign-in: %d", rec.Code)
			}
			var got []string
			for _, m := range logs.Records(t) {
				if m["msg"] == "passkey sign-in refused" {
					o, _ := m["outcome"].(string)
					got = append(got, o)
				}
			}
			if len(got) != 1 || got[0] != tc.outcome {
				t.Errorf("logged outcomes %q, want %q", got, tc.outcome)
			}
			events, err := listAuthEvents(context.Background(), srv.store, "user@example.com", 1)
			if err != nil || len(events) != 1 || events[0].EventType != store.AuthEventPasskey || events[0].Outcome != store.AuthOutcomeBadPasskey {
				t.Fatalf("the auth event = %+v, %v; want a refused passkey", events, err)
			}
		})
	}
}
