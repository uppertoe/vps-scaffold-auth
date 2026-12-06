// The signed identity assertion: /verify's answer to an admitted request
// carries a short-lived JWS (Remote-Assertion) whose claims repeat the
// Remote-* headers, signed with AUTH_SIGNING_KEY (internal/assertion).
//
// Phase 1: the gateway mints it and the guards pass it through; no app
// checks it yet. The apps' kit verifies it later against the published key
// set (signing-keys.pub), which the route renderer copies into each app.

package server

import (
	"fmt"
	"net/http"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/assertion"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

const headerAssertion = "Remote-Assertion"

// loadSigner makes the signer from AUTH_SIGNING_KEY, with the gateway's
// origin as its issuer. It returns nil, and no error, when neither the key
// nor AUTH_SIGNING_KEYS_FILE is set. The keys file declares that the gateway
// signs, so a keys file without a key is refused. The file must read cleanly
// and must list the key: a gateway signing with a key the apps were not
// given would have every assertion refused once the apps enforce.
func loadSigner(cfg *config.Config, origin string) (*assertion.Signer, error) {
	var signer *assertion.Signer
	if len(cfg.SigningKey) > 0 {
		var err error
		if signer, err = assertion.NewSigner(cfg.SigningKey, origin); err != nil {
			return nil, fmt.Errorf("AUTH_SIGNING_KEY: %v", err)
		}
	}
	if cfg.SigningKeysFile == "" {
		return signer, nil
	}
	if signer == nil {
		//lint:ignore ST1005 the owner's approved wording ends with a full stop
		return nil, fmt.Errorf("AUTH_SIGNING_KEYS_FILE is set but AUTH_SIGNING_KEY is empty, so the gateway would sign nothing. "+
			"Set AUTH_SIGNING_KEY to a key that %s lists, or remove AUTH_SIGNING_KEYS_FILE.", cfg.SigningKeysFile)
	}
	set, err := assertion.ReadKeySet(cfg.SigningKeysFile)
	if err != nil {
		return nil, fmt.Errorf("AUTH_SIGNING_KEYS_FILE %s: %v", cfg.SigningKeysFile, err)
	}
	if pub, ok := set[signer.KID()]; !ok || !pub.Equal(signer.PublicKey()) {
		return nil, fmt.Errorf("AUTH_SIGNING_KEYS_FILE %s does not list the public half of AUTH_SIGNING_KEY, so the apps would refuse every assertion the gateway signs. "+
			"Publish this line in the file and deploy it, or set AUTH_SIGNING_KEY back to a key the file lists: %s",
			cfg.SigningKeysFile, assertion.KeyLine(signer.PublicKey()))
	}
	return signer, nil
}

// logSigner says at start-up whether the gateway signs, and with which key.
func (s *Server) logSigner(logf func(string, ...any)) {
	switch {
	case s.signer == nil:
		logf("signed identity: AUTH_SIGNING_KEY is not set, so /verify sends no Remote-Assertion")
	case s.cfg.SigningKeysFile == "":
		logf("signed identity: /verify signs Remote-Assertion with key %s; AUTH_SIGNING_KEYS_FILE is not set, so the gateway has not checked that the apps were given this key", s.signer.KID())
	default:
		logf("signed identity: /verify signs Remote-Assertion with key %s, which %s lists", s.signer.KID(), s.cfg.SigningKeysFile)
	}
}

// admit answers /verify with 200 for a request to app: the identity headers
// and, when the gateway has a signing key, the assertion of the same values.
// user is empty for a request admitted by a network, and is then sent empty
// (see blankIdentity). Every 2xx from /verify is written here, so the
// assertion and the headers cannot differ.
func (s *Server) admit(w http.ResponseWriter, app, user, roles, reader string, now time.Time) {
	if reader == "network" {
		noteReason(w, reasonNetwork)
	} else {
		noteReason(w, reasonRole)
	}
	h := w.Header()
	h["Remote-User"] = []string{user}
	h["Remote-Email"] = []string{user}
	h[headerRoles] = []string{roles}
	h[headerReader] = []string{reader}
	if s.signer != nil {
		h[headerAssertion] = []string{s.signer.Mint(app, user, roles, reader, now)}
	} else {
		// Empty rather than absent, so that a guard's copy is empty too.
		blankIdentity(w, headerAssertion)
	}
	// The guard copies a renewed session cookie to the browser as one
	// header, so the answer carries one (session.OneSessionCookie).
	s.sessions.OneSessionCookie(w)
	w.WriteHeader(http.StatusOK)
}
