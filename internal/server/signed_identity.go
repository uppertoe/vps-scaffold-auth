// The signed identity assertion: /verify's answer to an admitted request
// carries a short-lived JWS (Remote-Assertion) whose claims repeat the
// Remote-* headers, signed with AUTH_SIGNING_KEY (internal/assertion).
//
// Phase 1: the gateway mints it and the guards pass it through; no app
// checks it yet. The apps' kit verifies it later against the published key
// set (signing-keys.pub), which the route renderer copies into each app.

package server

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/assertion"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

const headerAssertion = "Remote-Assertion"

// headerAssertionMLDSA87 carries the ML-DSA-87 assertion of contract version
// 2, beside Remote-Assertion. Every guard strips a client's copy. The
// contract writes it Remote-Assertion-ML-DSA-87; header names ignore case,
// and this is the form Go writes and reads, which is also the only spelling
// Caddy's {http.reverse_proxy.header.*} placeholder matches.
const headerAssertionMLDSA87 = "Remote-Assertion-Ml-Dsa-87"

// mldsaGuardContract is the first guard contract whose guards strip a
// client's Remote-Assertion-ML-DSA-87 and copy the gateway's.
const mldsaGuardContract = 2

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

// loadMLDSASigner makes the ML-DSA-87 signer, behind its note cache, from
// AUTH_SIGNING_KEY_ML_DSA_87, with the gateway's origin as its issuer. It
// returns nil, and no error, when neither the key nor its key file is set.
// Unlike the Ed25519 key, this key is published before it signs: the gateway
// refuses the key without AUTH_SIGNING_KEYS_FILE_ML_DSA_87, refuses the file
// without the key, and refuses a file that does not list the key, so no app
// is ever sent a note signed by a key it was not given.
//
// It also refuses the key unless the manifest declares guard contract 2 or
// later (contract, from @contract): an older catalogue neither strips a
// client's Remote-Assertion-ML-DSA-87 nor copies the gateway's, so an app
// could be handed a client's.
func loadMLDSASigner(cfg *config.Config, origin string, contract int) (*assertion.NoteCache, error) {
	if len(cfg.SigningKeyMLDSA87) == 0 {
		if cfg.SigningKeysFileMLDSA87 != "" {
			//lint:ignore ST1005 the message is a full sentence, as the Ed25519 one is
			return nil, fmt.Errorf("AUTH_SIGNING_KEYS_FILE_ML_DSA_87 is set but AUTH_SIGNING_KEY_ML_DSA_87 is empty, so the gateway would sign nothing with ML-DSA-87. "+
				"Set AUTH_SIGNING_KEY_ML_DSA_87 to a key that %s lists, or remove AUTH_SIGNING_KEYS_FILE_ML_DSA_87.", cfg.SigningKeysFileMLDSA87)
		}
		return nil, nil
	}
	if contract < mldsaGuardContract {
		return nil, fmt.Errorf("AUTH_SIGNING_KEY_ML_DSA_87 is set, but the manifest declares guard contract %d, and the ML-DSA-87 assertion needs %d, whose guards strip a client's Remote-Assertion-ML-DSA-87. "+
			"Copy deploy/auth.caddy from the gateway release into apps/auth/auth.caddy, render again and deploy, then set the key", contract, mldsaGuardContract)
	}
	signer, err := assertion.NewMLDSASigner(cfg.SigningKeyMLDSA87, origin)
	if err != nil {
		return nil, fmt.Errorf("AUTH_SIGNING_KEY_ML_DSA_87: %v", err)
	}
	line := assertion.KeyLineMLDSA87(signer.PublicKey())
	if cfg.SigningKeysFileMLDSA87 == "" {
		return nil, fmt.Errorf("AUTH_SIGNING_KEY_ML_DSA_87 is set but AUTH_SIGNING_KEYS_FILE_ML_DSA_87 is not, and an ML-DSA-87 key must be published before the gateway signs with it. "+
			"Publish this line in the server repo's signing-keys-ml-dsa-87.pub, deploy it, and set AUTH_SIGNING_KEYS_FILE_ML_DSA_87 to that file: %s", line)
	}
	set, err := assertion.ReadKeySetMLDSA87(cfg.SigningKeysFileMLDSA87)
	if err != nil {
		return nil, fmt.Errorf("AUTH_SIGNING_KEYS_FILE_ML_DSA_87 %s: %v", cfg.SigningKeysFileMLDSA87, err)
	}
	if pub, ok := set[signer.KID()]; !ok || !bytes.Equal(pub.Bytes(), signer.PublicKey()) {
		return nil, fmt.Errorf("AUTH_SIGNING_KEYS_FILE_ML_DSA_87 %s does not list the public half of AUTH_SIGNING_KEY_ML_DSA_87, so the apps would refuse every ML-DSA-87 assertion the gateway signs. "+
			"Publish this line in the file and deploy it, or set AUTH_SIGNING_KEY_ML_DSA_87 back to a key the file lists: %s",
			cfg.SigningKeysFileMLDSA87, line)
	}
	return assertion.NewNoteCache(signer), nil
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
	if s.mldsa != nil {
		logf("signed identity: /verify also signs Remote-Assertion-ML-DSA-87 with key %s, which %s lists", s.mldsa.Signer().KID(), s.cfg.SigningKeysFileMLDSA87)
	}
}

// admit answers /verify with 200 for a request to app: the identity headers
// and, when the gateway has a signing key, the assertion of the same values.
// user is empty for a request admitted by a network, and is then sent empty
// (see blankIdentity). tenant is the session's workspace, empty for none; it
// is signed into the notes only and sent in no header. Every 2xx from
// /verify is written here, so the assertion and the headers cannot differ.
//
// A tenant the notes refuse (assertion.ErrTenant) answers 500 with no
// identity, never a note without it: a workspace is either signed as stored
// or nothing is admitted.
func (s *Server) admit(w http.ResponseWriter, app, user, roles, reader, tenant string, now time.Time) {
	var ed, ml string
	if s.signer != nil || s.mldsa != nil {
		var err error
		if s.signer != nil {
			ed, err = s.signer.Mint(app, user, roles, reader, tenant, now)
		}
		if err == nil && s.mldsa != nil {
			ml, err = s.mldsa.Mint(app, user, roles, reader, tenant, now)
		}
		if err != nil {
			slog.Error("signed identity: a session's workspace is not a valid tenant, so the request is refused", "app", logValue(app))
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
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
		h[headerAssertion] = []string{ed}
	} else {
		// Empty rather than absent, so that a guard's copy is empty too.
		blankIdentity(w, headerAssertion)
	}
	if s.mldsa != nil {
		h[headerAssertionMLDSA87] = []string{ml}
	} else {
		blankIdentity(w, headerAssertionMLDSA87)
	}
	// The guard copies a renewed session cookie to the browser as one
	// header, so the answer carries one (session.OneSessionCookie).
	s.sessions.OneSessionCookie(w)
	w.WriteHeader(http.StatusOK)
}
