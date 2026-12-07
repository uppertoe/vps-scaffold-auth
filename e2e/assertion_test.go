//go:build e2e

package e2e

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// forgedAssertion is a well-formed token a client might send, signed by no
// key the gateway holds. No guard may pass it to an app.
const forgedAssertion = "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCIsImtpZCI6ImZvcmdlZCJ9." +
	"eyJzdWIiOiJib3NzQGFkbWlucy5leGFtcGxlIiwicm9sZXMiOiJhZG1pbiJ9.Zm9yZ2Vk"

// forgedMLDSAAssertion stands for a client's copy of the ML-DSA-87
// assertion (contract version 2). The gateway in this run signs none, so any
// Remote-Assertion-ML-DSA-87 an app receives is a client's, which every route
// must delete.
const forgedMLDSAAssertion = "eyJhbGciOiJNTC1EU0EtODciLCJ0eXAiOiJKV1QiLCJraWQiOiJmb3JnZWQifQ." +
	"eyJzdWIiOiJib3NzQGFkbWlucy5leGFtcGxlIiwicm9sZXMiOiJhZG1pbiJ9.Zm9yZ2Vk"

// appGotNoMLDSAAssertion checks that the app received no
// Remote-Assertion-ML-DSA-87, on any route.
func appGotNoMLDSAAssertion(t *testing.T, what string, h http.Header) {
	t.Helper()
	if v := h.Values("Remote-Assertion-ML-DSA-87"); len(v) != 0 {
		t.Errorf("%s: the app received Remote-Assertion-ML-DSA-87 %q, want none", what, v)
	}
}

// assertionCases reports whether the catalogue under test carries the
// assertion (scripts/e2e.sh sets E2E_ASSERTION); a server's copy that does not
// yet skips these checks.
func assertionCases() bool { return os.Getenv("E2E_ASSERTION") != "" }

// appGotAssertion checks, as the apps' kit will, the Remote-Assertion an app
// received: exactly one, signed by the key in this run's published key set
// (E2E_SIGNING_PUB, "kid x"), with the fixed header, for app, from the auth
// host, fresh, and with claims equal to the Remote-* headers the app received
// beside it. reader is the kind of reader the gateway admitted, which the
// guards do not pass to the app.
func appGotAssertion(t *testing.T, what string, h http.Header, app, reader string) {
	t.Helper()
	appGotNoMLDSAAssertion(t, what, h)
	if !assertionCases() {
		return
	}
	toks := h.Values("Remote-Assertion")
	if len(toks) != 1 {
		t.Errorf("%s: the app received %d Remote-Assertion headers, want exactly one: %q", what, len(toks), toks)
		return
	}
	kid, x, ok := strings.Cut(os.Getenv("E2E_SIGNING_PUB"), " ")
	pub, err := base64.RawURLEncoding.DecodeString(x)
	if !ok || err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("E2E_SIGNING_PUB %q is not a key set line", os.Getenv("E2E_SIGNING_PUB"))
	}
	parts := strings.Split(toks[0], ".")
	if len(parts) != 3 {
		t.Errorf("%s: the app received an assertion of %d parts: %q", what, len(parts), toks[0])
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		t.Errorf("%s: the app's assertion does not verify with the published key: %q", what, toks[0])
		return
	}
	hdr, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if string(hdr) != `{"alg":"EdDSA","typ":"JWT","kid":"`+kid+`"}` {
		t.Errorf("%s: header %s", what, hdr)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		Iss, Aud, Sub, Roles, Reader, Jti string
		Iat, Exp                          int64
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Errorf("%s: claims %s: %v", what, raw, err)
		return
	}
	if c.Iss != authHost || c.Aud != app || c.Sub != h.Get("Remote-User") || c.Sub != h.Get("Remote-Email") ||
		c.Roles != h.Get("Remote-Roles") || c.Reader != reader {
		t.Errorf("%s: claims %s differ from what the app received: Remote-User %q, Remote-Roles %q, app %s, reader %s",
			what, raw, h.Get("Remote-User"), h.Get("Remote-Roles"), app, reader)
	}
	if c.Exp != c.Iat+60 || time.Since(time.Unix(c.Iat, 0)).Abs() > 30*time.Second || c.Jti == "" {
		t.Errorf("%s: iat %d, exp %d, jti %q", what, c.Iat, c.Exp, c.Jti)
	}
}

// appGotNoAssertion checks that a public route's app received none, even
// when the client sent one.
func appGotNoAssertion(t *testing.T, what string, h http.Header) {
	t.Helper()
	appGotNoMLDSAAssertion(t, what, h)
	if assertionCases() && len(h.Values("Remote-Assertion")) != 0 {
		t.Errorf("%s: the app received Remote-Assertion %q, want none", what, h.Values("Remote-Assertion"))
	}
}
