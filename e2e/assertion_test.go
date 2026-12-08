//go:build e2e

package e2e

import (
	"crypto/ed25519"
	"crypto/mldsa"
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
// assertion (contract version 2), which every route must delete. Where the
// guards copy the gateway's (E2E_ASSERTION_ML_DSA_87), a guarded app receives
// exactly the gateway's; anywhere else it receives none.
const forgedMLDSAAssertion = "eyJhbGciOiJNTC1EU0EtODciLCJ0eXAiOiJKV1QiLCJraWQiOiJmb3JnZWQifQ." +
	"eyJzdWIiOiJib3NzQGFkbWlucy5leGFtcGxlIiwicm9sZXMiOiJhZG1pbiJ9.Zm9yZ2Vk"

// underscoreForged are identity headers spelt with underscores or dots,
// which CGI, WSGI and PHP servers read as the hyphenated header. Guard
// contract 2 deletes every header whose name holds either, on every route,
// and Caddy 2.11 drops them itself by default.
var underscoreForged = map[string]string{
	"Remote_User": "boss@admins.example", "Remote_Email": "boss@admins.example",
	"Remote_Roles": "admin", "Remote_Reader": "person", "Remote_Assertion": forgedAssertion,
	"Remote_Assertion_ML_DSA_87": forgedMLDSAAssertion, "X_Auth_App": "e2e-open", "X_Reader": "person",
	"Remote.User": "boss@admins.example", "Remote.Roles": "admin", "Remote.Assertion": forgedAssertion,
	"Remote_Team": "wforged", "Remote.Team": "wforged",
	"Remote_Tenant": "wforged", "Remote.Tenant": "wforged",
}

// forgedTeam is a client's Remote-Team. The gateway sends no team
// header (the team travels only as a claim in the signed note), and every
// route deletes a client's copy, so no app ever receives one.
const forgedTeam = "wforged"

// withUnderscores returns h with every header of underscoreForged added,
// and a forged Remote-Team and Remote-Tenant (the header's name before the rename).
func withUnderscores(h map[string]string) map[string]string {
	out := map[string]string{"Remote-Team": forgedTeam, "Remote-Tenant": forgedTeam}
	for k, v := range h {
		out[k] = v
	}
	for k, v := range underscoreForged {
		out[k] = v
	}
	return out
}

// appGotNoUnderscoreHeaders fails when the app received any header whose
// name holds an underscore or a dot.
func appGotNoUnderscoreHeaders(t *testing.T, what string, h http.Header) {
	t.Helper()
	for k, v := range h {
		if strings.ContainsAny(k, "_.") {
			t.Errorf("%s: the app received %s %q, whose name holds an underscore or a dot", what, k, v)
		}
	}
}

// appGotNoMLDSAAssertion checks that the app received no
// Remote-Assertion-ML-DSA-87.
func appGotNoMLDSAAssertion(t *testing.T, what string, h http.Header) {
	t.Helper()
	if v := h.Values("Remote-Assertion-ML-DSA-87"); len(v) != 0 {
		t.Errorf("%s: the app received Remote-Assertion-ML-DSA-87 %q, want none", what, v)
	}
}

// appGotMLDSAAssertion checks, as an app on contract version 2 would, the
// Remote-Assertion-ML-DSA-87 a guarded app received: exactly one, signed with
// ML-DSA-87 by the key in this run's ML-DSA-87 key file, with the fixed
// header and with the same claims as the Ed25519 assertion beside it, which
// appGotAssertion has checked against the headers.
func appGotMLDSAAssertion(t *testing.T, what string, h http.Header) {
	t.Helper()
	if os.Getenv("E2E_ASSERTION_ML_DSA_87") == "" {
		appGotNoMLDSAAssertion(t, what, h)
		return
	}
	toks := h.Values("Remote-Assertion-ML-DSA-87")
	if len(toks) != 1 {
		t.Errorf("%s: the app received %d Remote-Assertion-ML-DSA-87 headers, want exactly one: %q", what, len(toks), toks)
		return
	}
	kid, x, ok := strings.Cut(os.Getenv("E2E_SIGNING_PUB_ML_DSA_87"), " ")
	raw, err := base64.RawURLEncoding.DecodeString(x)
	if !ok || err != nil {
		t.Fatalf("E2E_SIGNING_PUB_ML_DSA_87 is not a key file line")
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
	if err != nil {
		t.Fatalf("E2E_SIGNING_PUB_ML_DSA_87: %v", err)
	}
	parts := strings.Split(toks[0], ".")
	if len(parts) != 3 {
		t.Errorf("%s: the app received an ML-DSA-87 assertion of %d parts", what, len(parts))
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || mldsa.Verify(pub, []byte(parts[0]+"."+parts[1]), sig, nil) != nil {
		t.Errorf("%s: the app's ML-DSA-87 assertion does not verify with the published key: %.80q", what, toks[0])
		return
	}
	hdr, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if string(hdr) != `{"alg":"ML-DSA-87","typ":"JWT","kid":"`+kid+`"}` {
		t.Errorf("%s: ML-DSA-87 header %s", what, hdr)
	}
	ed := strings.Split(h.Get("Remote-Assertion"), ".")
	if len(ed) == 3 {
		var a, b map[string]any
		ra, _ := base64.RawURLEncoding.DecodeString(parts[1])
		rb, _ := base64.RawURLEncoding.DecodeString(ed[1])
		if json.Unmarshal(ra, &a) != nil || json.Unmarshal(rb, &b) != nil {
			t.Errorf("%s: claims %s and %s", what, ra, rb)
			return
		}
		for _, k := range []string{"iss", "aud", "sub", "roles", "reader"} {
			if a[k] != b[k] {
				t.Errorf("%s: the ML-DSA-87 claim %s is %v, the Ed25519 claim %v", what, k, a[k], b[k])
			}
		}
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
	appGotNoUnderscoreHeaders(t, what, h)
	appGotMLDSAAssertion(t, what, h)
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
	// The standard build signs no team, and no header carries one.
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) == nil {
		if v, ok := keys["team"]; ok {
			t.Errorf("%s: the note carries team %s; the standard build signs none", what, v)
		}
	}
	if v := h.Values("Remote-Team"); len(v) != 0 {
		t.Errorf("%s: the app received Remote-Team %q", what, v)
	}
	if v := h.Values("Remote-Tenant"); len(v) != 0 {
		t.Errorf("%s: the app received Remote-Tenant %q", what, v)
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
	appGotNoUnderscoreHeaders(t, what, h)
	appGotNoMLDSAAssertion(t, what, h)
	if assertionCases() && len(h.Values("Remote-Assertion")) != 0 {
		t.Errorf("%s: the app received Remote-Assertion %q, want none", what, h.Values("Remote-Assertion"))
	}
}
