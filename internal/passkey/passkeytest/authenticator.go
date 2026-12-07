// Package passkeytest is the software passkey authenticator for this
// module's tests: passkey/softauthn, with its ceremonies returned in the
// verifier's own types (passkey.Registration and passkey.Assertion). It is
// never linked into the gateway binary.
package passkeytest

import (
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey"
	"github.com/uppertoe/vps-scaffold-auth/passkey/softauthn"
)

// Authenticator holds one passkey. Its fields and its other methods are
// softauthn.Authenticator's.
type Authenticator struct {
	softauthn.Authenticator
}

// WindowsHello is the identifier (AAGUID) Windows Hello reports.
var WindowsHello = softauthn.WindowsHello

// New makes an authenticator with a fresh P-256 key and credential ID.
func New() *Authenticator { return &Authenticator{*softauthn.New()} }

// NewComputer makes an authenticator that models a computer's own one, as
// Windows Hello reports itself: held by the computer ("platform";
// "internal"), not synced, and counting its signatures.
func NewComputer() *Authenticator { return &Authenticator{*softauthn.NewComputer()} }

// ClientData builds clientDataJSON for a ceremony.
func ClientData(typ string, challenge []byte, origin string) []byte {
	return softauthn.ClientData(typ, challenge, origin)
}

// Register answers navigator.credentials.create for rpID and origin.
func (a *Authenticator) Register(rpID, origin string, challenge, userHandle []byte) passkey.Registration {
	r := a.Authenticator.Register(rpID, origin, challenge, userHandle)
	return passkey.Registration{
		CredentialID:      r.CredentialID,
		ClientDataJSON:    r.ClientDataJSON,
		AuthenticatorData: r.AuthenticatorData,
		PublicKey:         r.PublicKey,
		PublicKeyAlg:      r.PublicKeyAlg,
		Attachment:        r.Attachment,
		Transports:        r.Transports,
	}
}

// SignIn answers navigator.credentials.get for rpID and origin. A counting
// authenticator advances its counter first, as a real one does.
func (a *Authenticator) SignIn(rpID, origin string, challenge []byte) passkey.Assertion {
	return assertion(a.Authenticator.SignIn(rpID, origin, challenge))
}

// SignWith signs arbitrary authenticator data and client data, for tests that
// tamper with either.
func (a *Authenticator) SignWith(authData, clientData []byte) passkey.Assertion {
	return assertion(a.Authenticator.SignWith(authData, clientData))
}

func assertion(s softauthn.Assertion) passkey.Assertion {
	return passkey.Assertion{
		CredentialID:      s.CredentialID,
		ClientDataJSON:    s.ClientDataJSON,
		AuthenticatorData: s.AuthenticatorData,
		Signature:         s.Signature,
		UserHandle:        s.UserHandle,
	}
}
