package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/passkey"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// A passkey stored in the database in the format the gateway has always
// written (the fixed bytes in passkeytest) signs in through the handler, so a
// change to the verifier cannot quietly require everyone to add theirs again.
func TestStoredPasskeySignsInThroughTheHandler(t *testing.T) {
	// Standard build only: passkeys are closed in the demonstration build.
	standardOnly(t)
	srv, _ := pkServer(t, nil)
	a := passkeytest.Stored()
	if _, err := srv.store.CreatePasskey(context.Background(), store.Passkey{
		Email:        "user@example.com",
		CredentialID: passkeytest.Unhex(passkeytest.StoredCredentialIDHex),
		Alg:          passkey.AlgES256,
		PublicKey:    passkeytest.Unhex(passkeytest.StoredSPKIHex),
		UserHandle:   passkeytest.Unhex(passkeytest.StoredUserHandleHex),
		Label:        "iPhone",
		CreatedAt:    srv.now(),
	}); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	if rec := signInWith(t, c, a); rec.Code != http.StatusFound {
		t.Fatalf("sign-in with a stored passkey: %d %s", rec.Code, rec.Body.String())
	}
	if verifyAny(t, srv, c).Code != http.StatusOK {
		t.Fatal("no session after signing in with a stored passkey")
	}
	if id := readSession(t, srv, c); id.Email != "user@example.com" || id.PK == 0 {
		t.Fatalf("session %+v does not name the stored passkey", id)
	}
}

// The algorithm is stored with each passkey at registration.
func TestRegistrationStoresTheAlgorithm(t *testing.T) {
	// Standard build only: passkeys are closed in the demonstration build.
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	c := newClient(t, srv.Handler())
	if rec := register(t, c, passkeytest.New(), phoneSignIn(t, c, sender, "user@example.com").Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("register: %d", rec.Code)
	}
	list, err := srv.store.ListPasskeys(context.Background(), "user@example.com")
	if err != nil || len(list) != 1 || list[0].Alg != passkey.AlgES256 {
		t.Fatalf("stored passkeys %+v, %v; want one with ES256 (-7)", list, err)
	}
}

// A stored passkey whose algorithm the policy does not allow is refused at
// sign-in with the usual wording, though its key and signature are good, so
// withdrawing an algorithm needs no other change.
func TestStoredPasskeyWithAnUnlistedAlgorithmIsRefused(t *testing.T) {
	// Standard build only: passkeys are closed in the demonstration build.
	standardOnly(t)
	srv, _ := pkServer(t, nil)
	a := passkeytest.Stored()
	if _, err := srv.store.CreatePasskey(context.Background(), store.Passkey{
		Email:        "user@example.com",
		CredentialID: passkeytest.Unhex(passkeytest.StoredCredentialIDHex),
		Alg:          -8, // EdDSA, which the policy does not list
		PublicKey:    passkeytest.Unhex(passkeytest.StoredSPKIHex),
		UserHandle:   passkeytest.Unhex(passkeytest.StoredUserHandleHex),
		Label:        "iPhone",
		CreatedAt:    srv.now(),
	}); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, srv.Handler())
	rec := signInWith(t, c, a)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "Your passkey could not be used to sign in.") {
		t.Fatalf("sign-in with an unlisted algorithm: %d %s", rec.Code, rec.Body.String())
	}
	if c.cookies[session.SessionCookie] != nil {
		t.Fatal("a session was started")
	}
}
