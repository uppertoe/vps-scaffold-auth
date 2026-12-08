package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/assertion"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The test signing key is RFC 8032's first test seed, which is RFC 8037's
// example key. RFC 8037 (appendix A.3) publishes its public key and its RFC
// 7638 thumbprint, so the kid is checked against a value the gateway did not
// compute.
const (
	testSigningSeed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	testSigningX    = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	testSigningKid  = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
)

func testSeed(t *testing.T) []byte {
	t.Helper()
	b, err := hex.DecodeString(testSigningSeed)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// withSigner gives srv the test signing key, as AUTH_SIGNING_KEY would.
func withSigner(t *testing.T, srv *Server) {
	t.Helper()
	s, err := assertion.NewSigner(testSeed(t), srv.origin)
	if err != nil {
		t.Fatal(err)
	}
	srv.signer = s
}

// checkAssertion verifies the answer's Remote-Assertion as an app would,
// written apart from the minting code: it checks the signature with
// crypto/ed25519 against RFC 8037's published public key, then that the
// header is exactly the fixed one and that every claim equals the matching
// Remote-* header in the same answer. It returns the claims.
func checkAssertion(t *testing.T, what string, srv *Server, rec *httptest.ResponseRecorder, app string) map[string]any {
	t.Helper()
	res := rec.Result()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: status %d to %q, want 200", what, res.StatusCode, res.Header.Get("Location"))
	}
	toks := res.Header.Values("Remote-Assertion")
	if len(toks) != 1 {
		t.Fatalf("%s: %d Remote-Assertion headers, want exactly one", what, len(toks))
	}
	parts := strings.Split(toks[0], ".")
	if len(parts) != 3 {
		t.Fatalf("%s: the assertion has %d parts", what, len(parts))
	}
	pub, _ := base64.RawURLEncoding.DecodeString(testSigningX)
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatalf("%s: the signature does not verify with the published key", what)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if string(raw) != `{"alg":"EdDSA","typ":"JWT","kid":"`+testSigningKid+`"}` {
		t.Errorf("%s: header = %s", what, raw)
	}
	raw, _ = base64.RawURLEncoding.DecodeString(parts[1])
	c := map[string]any{}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("%s: claims %s: %v", what, raw, err)
	}
	one := func(name string) string {
		v := res.Header.Values(name)
		if len(v) != 1 {
			t.Errorf("%s: %d %s headers, want one", what, len(v), name)
			return ""
		}
		return v[0]
	}
	want := map[string]any{
		"iss": "https://auth.example.com", "aud": app,
		"sub": one("Remote-User"), "roles": one("Remote-Roles"), "reader": one("Remote-Reader"),
		"iat": float64(srv.now().Unix()), "exp": float64(srv.now().Unix() + 60),
	}
	for k, v := range want {
		if c[k] != v {
			t.Errorf("%s: claim %s = %v, want %v", what, k, c[k], v)
		}
	}
	if c["sub"] != one("Remote-Email") {
		t.Errorf("%s: sub %v differs from Remote-Email %q", what, c["sub"], one("Remote-Email"))
	}
	if jti, _ := c["jti"].(string); len(jti) != 16 {
		t.Errorf("%s: jti %q is not 96 bits in base64url", what, jti)
	}
	if len(c) != len(want)+1 {
		t.Errorf("%s: claims %v, want exactly iss aud sub roles reader iat exp jti", what, c)
	}
	return c
}

// noAssertion fails when a refusal carries an assertion.
func noAssertion(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if v := rec.Result().Header.Values("Remote-Assertion"); len(v) != 0 {
		t.Errorf("%s: answered %d with Remote-Assertion %q, want none", what, rec.Code, v)
	}
}

func fixedClock(srv *Server) {
	now := time.Now().Truncate(time.Second)
	srv.now = func() time.Time { return now }
}

// A person, a network reader and a refusal: the assertion's claims are the
// headers of the same answer, and a refusal carries none.
func TestAssertionForAPersonAndANetwork(t *testing.T) {
	srv, sender := rolesServer(t, "rdh=10.0.0.0/8")
	withSigner(t, srv)
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "admin", Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})

	fixedClock(srv)
	anon := newClient(t, srv.Handler())
	c := checkAssertion(t, "a network reader", srv, anon.get("/verify", roleGuard("nd", "")), "nd")
	if c["sub"] != "" || c["reader"] != "network" || c["roles"] != "user" {
		t.Errorf("a network reader's claims = %v", c)
	}
	noAssertion(t, "no session, no network role", anon.get("/verify", roleGuard("caffeine", "")))
	noAssertion(t, "no app named", anon.get("/verify", map[string]string{"X-Forwarded-Host": "caffeine.example.com"}))

	p := newClient(t, srv.Handler())
	loginAs(t, p, sender, "user@example.com", nil)
	c = checkAssertion(t, "a person", srv, p.get("/verify", roleGuard("caffeine", "admin")), "caffeine")
	if c["sub"] != "user@example.com" || c["reader"] != "person" || !strings.Contains(c["roles"].(string), "admin") {
		t.Errorf("a person's claims = %v", c)
	}
	checkAssertion(t, "a person through the person guard", srv, p.get("/verify", personGuard("caffeine", "")), "caffeine")
	noAssertion(t, "a person refused by an app", p.get("/verify", roleGuard("enquiries", "")))
	noAssertion(t, "a person at an undeclared role", p.get("/verify", roleGuard("nd", "admin")))
	noAssertion(t, "a guard on another app's host", p.get("/verify", map[string]string{"X-Auth-App": "caffeine", "X-Forwarded-Host": "nd.example.com"}))
}

// A break-glass card is a card in its own app; a person guard refuses it.
// (In another app inside its network it is admitted as a network reader,
// by policy.Decide and admit, which TestAssertionForAPersonAndANetwork
// covers.)
func TestAssertionForACard(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "RDH=10.0.0.0/8")
	withSigner(t, srv)
	mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	_, token := newWarehouseCard(t, srv, admin, "Desk 40", "emergency", "/emergency/start")
	fixedClock(srv)
	c := newClient(t, srv.Handler())
	c.scan(token)
	cl := checkAssertion(t, "a card in its own role", srv, c.get("/verify", warehouseGuard("emergency")), "warehouse")
	if cl["sub"] != "breakglass:Desk 40" || cl["reader"] != "card" || cl["roles"] != "emergency" {
		t.Errorf("a card's claims = %v", cl)
	}
	noAssertion(t, "a card at the person guard", c.get("/verify", personGuard("warehouse", "")))
}

// A guest is a person in the app open to guests, and is refused elsewhere.
func TestAssertionForAGuest(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := guestServer(t)
	withSigner(t, srv)
	fixedClock(srv)
	c := newClient(t, srv.Handler())
	loginGuest(t, c, sender, strangerAddr)
	cl := checkAssertion(t, "a guest", srv, c.get("/verify", roleGuard("apply", "")), "apply")
	if cl["sub"] != strangerAddr || cl["reader"] != "person" || cl["roles"] != "user" {
		t.Errorf("a guest's claims = %v", cl)
	}
	noAssertion(t, "a guest in a staff app", c.get("/verify", roleGuard(staffHarnessApp, "")))
}

// Without AUTH_SIGNING_KEY, an admitted request's Remote-Assertion is empty,
// so that a guard's copy is empty too, and nothing is signed.
func TestNoSigningKeyNoAssertion(t *testing.T) {
	srv, sender := rolesServer(t, "")
	if srv.signer != nil {
		t.Fatal("a signer without AUTH_SIGNING_KEY")
	}
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	rec := c.get("/verify", roleGuard("caffeine", ""))
	if v := rec.Result().Header.Values("Remote-Assertion"); rec.Code != http.StatusOK || len(v) != 1 || v[0] != "" {
		t.Errorf("without a key: %d with Remote-Assertion %q, want 200 and one empty value", rec.Code, v)
	}
}

// The start-up checks: the key is optional while AUTH_SIGNING_KEYS_FILE is
// unset; with the file set, the gateway refuses to start without a key or
// unless the file lists its own key, and the refusal gives the line to
// publish; a malformed or missing file is refused.
func TestSigningKeyAtStartUp(t *testing.T) {
	base, sender := testServer(t)
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	_, otherLine := assertion.Generate()
	ourLine := testSigningKid + " " + testSigningX
	start := func(seed []byte, file string) (*Server, error) {
		cfg := *base.cfg
		cfg.SigningKey, cfg.SigningKeysFile = seed, file
		return New(&cfg, base.store, sender)
	}

	cases := []struct {
		name    string
		seed    []byte
		file    string
		refused []string
	}{
		{"no key, no file", nil, "", nil},
		{"a key, no file", testSeed(t), "", nil},
		{"a key the file lists", testSeed(t), write("ours.pub", "# rotation: old then new\n"+otherLine+"\n"+ourLine+"\n"), nil},
		{"no key, a file", nil, write("other.pub", otherLine+"\n"),
			[]string{"AUTH_SIGNING_KEYS_FILE is set but AUTH_SIGNING_KEY is empty", filepath.Join(dir, "other.pub")}},
		{"a key the file does not list", testSeed(t), write("other2.pub", otherLine+"\n"),
			[]string{"does not list the public half of AUTH_SIGNING_KEY", ourLine}},
		{"an empty file", testSeed(t), write("empty.pub", ""), []string{"does not list"}},
		{"a malformed file", testSeed(t), write("bad.pub", testSigningKid+"\n"), []string{"AUTH_SIGNING_KEYS_FILE", "line 1"}},
		{"a kid that is not its key's", testSeed(t), write("swapped.pub", strings.Fields(otherLine)[0]+" "+testSigningX+"\n"), []string{"not the thumbprint"}},
		{"a missing file", testSeed(t), filepath.Join(dir, "missing.pub"), []string{"AUTH_SIGNING_KEYS_FILE"}},
	}
	for _, tc := range cases {
		srv, err := start(tc.seed, tc.file)
		if tc.refused == nil {
			if err != nil {
				t.Errorf("%s: refused: %v", tc.name, err)
				continue
			}
			if (srv.signer != nil) != (tc.seed != nil) {
				t.Errorf("%s: signer %v", tc.name, srv.signer)
			}
			if srv.signer != nil && srv.signer.KID() != testSigningKid {
				t.Errorf("%s: kid %s, want RFC 8037's %s", tc.name, srv.signer.KID(), testSigningKid)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: started", tc.name)
			continue
		}
		for _, w := range tc.refused {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: refusal %q lacks %q", tc.name, err, w)
			}
		}
		if strings.Contains(err.Error(), testSigningSeed[:16]) {
			t.Errorf("%s: the refusal quotes the private key", tc.name)
		}
	}
}

// The start log says whether the gateway signs, with which key, and whether
// the published set was checked.
func TestSigningKeyStartLog(t *testing.T) {
	srv, _ := testServer(t)
	var got []string
	logf := func(f string, a ...any) { got = append(got, fmt.Sprintf(f, a...)) }
	srv.logSigner(logf)
	withSigner(t, srv)
	srv.logSigner(logf)
	srv.cfg.SigningKeysFile = "/etc/vps-auth/signing-keys.pub"
	srv.logSigner(logf)
	want := []string{"AUTH_SIGNING_KEY is not set, so /verify sends no Remote-Assertion",
		"with key " + testSigningKid + "; AUTH_SIGNING_KEYS_FILE is not set",
		"with key " + testSigningKid + ", which /etc/vps-auth/signing-keys.pub lists"}
	for i, w := range want {
		if i >= len(got) || !strings.Contains(got[i], w) {
			t.Errorf("log line %d = %q, want it to contain %q", i, got, w)
		}
	}
}
