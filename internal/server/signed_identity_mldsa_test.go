package server

import (
	"crypto/mldsa"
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

// The ML-DSA-87 test key is RFC 9964's all-zero seed, whose public key and
// kid the RFC publishes (appendix A.1), so the kid is checked against a
// value the gateway did not compute.
const (
	testMLDSASeed = "0000000000000000000000000000000000000000000000000000000000000000"
	testMLDSAKid  = "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU"
)

func testMLDSASeedBytes(t *testing.T) []byte {
	t.Helper()
	b, _ := hex.DecodeString(testMLDSASeed)
	return b
}

// withMLDSASigner gives srv the ML-DSA-87 test key behind a note cache, as
// AUTH_SIGNING_KEY_ML_DSA_87 would.
func withMLDSASigner(t *testing.T, srv *Server) {
	t.Helper()
	s, err := assertion.NewMLDSASigner(testMLDSASeedBytes(t), srv.origin)
	if err != nil {
		t.Fatal(err)
	}
	srv.mldsa = assertion.NewNoteCache(s)
}

// testMLDSAPublic is the test key's public half, parsed from its line in a
// key file as an app would read it.
func testMLDSAPublic(t *testing.T) *mldsa.PublicKey {
	t.Helper()
	s, _ := assertion.NewMLDSASigner(testMLDSASeedBytes(t), "https://auth.example.com")
	set, err := assertion.ParseKeySetMLDSA87(strings.NewReader(assertion.KeyLineMLDSA87(s.PublicKey())))
	if err != nil {
		t.Fatal(err)
	}
	return set[testMLDSAKid]
}

// checkMLDSAAssertion verifies the answer's Remote-Assertion-ML-DSA-87 as an
// app on contract version 2 would: exactly one, the fixed header, an
// ML-DSA-87 signature under the published key with an empty context, and
// every claim equal to the matching Remote-* header of the same answer. It
// returns the token.
func checkMLDSAAssertion(t *testing.T, what string, srv *Server, rec *httptest.ResponseRecorder, app string) string {
	t.Helper()
	res := rec.Result()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: status %d, want 200", what, res.StatusCode)
	}
	toks := res.Header.Values("Remote-Assertion-ML-DSA-87")
	if len(toks) != 1 {
		t.Fatalf("%s: %d Remote-Assertion-ML-DSA-87 headers, want exactly one", what, len(toks))
	}
	parts := strings.Split(toks[0], ".")
	if len(parts) != 3 {
		t.Fatalf("%s: %d parts", what, len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || mldsa.Verify(testMLDSAPublic(t), []byte(parts[0]+"."+parts[1]), sig, nil) != nil {
		t.Fatalf("%s: the signature does not verify with the published key", what)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if string(raw) != `{"alg":"ML-DSA-87","typ":"JWT","kid":"`+testMLDSAKid+`"}` {
		t.Errorf("%s: header = %s", what, raw)
	}
	raw, _ = base64.RawURLEncoding.DecodeString(parts[1])
	var c assertion.Claims
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("%s: claims %s: %v", what, raw, err)
	}
	h := res.Header
	if c.Iss != "https://auth.example.com" || c.Aud != app || c.Sub != h.Get("Remote-User") || c.Sub != h.Get("Remote-Email") ||
		c.Roles != h.Get("Remote-Roles") || c.Reader != h.Get("Remote-Reader") || c.Exp != c.Iat+60 {
		t.Errorf("%s: claims %s differ from the headers: Remote-User %q, Remote-Roles %q, Remote-Reader %q",
			what, raw, h.Get("Remote-User"), h.Get("Remote-Roles"), h.Get("Remote-Reader"))
	}
	if now := srv.now().Unix(); c.Iat > now || c.Exp-now < 15 {
		t.Errorf("%s: iat %d, exp %d at %d: the note was sent with less than 15 seconds left", what, c.Iat, c.Exp, now)
	}
	return toks[0]
}

// With both keys, an admission carries both assertions, each with the
// headers' values. The ML-DSA-87 note is reused for the same claims and
// signed afresh when a role is given, so it never differs from the headers.
// A refusal carries neither.
func TestMLDSAAssertionFollowsTheHeaders(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServer(t, "rdh=10.0.0.0/8")
	withSigner(t, srv)
	withMLDSASigner(t, srv)
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	fixedClock(srv)

	p := newClient(t, srv.Handler())
	loginAs(t, p, sender, "user@example.com", nil)
	rec := p.get("/verify", roleGuard("caffeine", ""))
	checkAssertion(t, "the Ed25519 assertion beside it", srv, rec, "caffeine")
	first := checkMLDSAAssertion(t, "a person", srv, rec, "caffeine")
	if again := checkMLDSAAssertion(t, "the same person again", srv, p.get("/verify", roleGuard("caffeine", "")), "caffeine"); again != first {
		t.Error("the same claims were signed again instead of reusing the note")
	}

	// A role given changes Remote-Roles, so the cached note is not sent.
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "admin", Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	rec = p.get("/verify", roleGuard("caffeine", ""))
	if !strings.Contains(rec.Result().Header.Get("Remote-Roles"), "admin") {
		t.Fatalf("the role was not given: Remote-Roles %q", rec.Result().Header.Get("Remote-Roles"))
	}
	if after := checkMLDSAAssertion(t, "after a role was given", srv, rec, "caffeine"); after == first {
		t.Error("the note from before the role was given was sent")
	}

	anon := newClient(t, srv.Handler())
	checkMLDSAAssertion(t, "a network reader", srv, anon.get("/verify", roleGuard("nd", "")), "nd")
	for what, rec := range map[string]*httptest.ResponseRecorder{
		"no session, no network role": anon.get("/verify", roleGuard("caffeine", "")),
		"a person refused by an app":  p.get("/verify", roleGuard("enquiries", "")),
	} {
		if v := rec.Result().Header.Values("Remote-Assertion-ML-DSA-87"); len(v) != 0 {
			t.Errorf("%s: answered %d with Remote-Assertion-ML-DSA-87 %q, want none", what, rec.Code, v)
		}
	}
}

// Without AUTH_SIGNING_KEY_ML_DSA_87, the gateway is as it was: nothing is
// signed with ML-DSA, the Ed25519 assertion is unchanged, and the second
// header is sent empty, as Remote-Assertion is without its key, so that a
// guard's copy is empty rather than Caddy's placeholder text.
func TestNoMLDSAKeyNoMLDSAAssertion(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServer(t, "")
	if srv.mldsa != nil {
		t.Fatal("an ML-DSA signer without AUTH_SIGNING_KEY_ML_DSA_87")
	}
	withSigner(t, srv)
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	fixedClock(srv)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	rec := c.get("/verify", roleGuard("caffeine", ""))
	checkAssertion(t, "the Ed25519 assertion without an ML-DSA key", srv, rec, "caffeine")
	if v := rec.Result().Header.Values("Remote-Assertion-ML-DSA-87"); len(v) != 1 || v[0] != "" {
		t.Errorf("without an ML-DSA key: Remote-Assertion-ML-DSA-87 %q, want one empty value", v)
	}
}

// The start-up checks. The ML-DSA-87 key is published before it signs: the
// gateway refuses the key without its key file, the file without the key,
// and a file that does not list the key, and each refusal says what to do
// without quoting the seed.
func TestMLDSASigningKeyAtStartUp(t *testing.T) {
	base, sender := testServer(t)
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	_, otherLine, err := assertion.GenerateMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	s, _ := assertion.NewMLDSASigner(testMLDSASeedBytes(t), "https://auth.example.com")
	ourLine := assertion.KeyLineMLDSA87(s.PublicKey())
	// The harness's manifest with guard contract 2, which the ML-DSA-87 key
	// needs, and with 1.
	manifest := func(contract int) string {
		return write(fmt.Sprintf("app-roles-%d.tsv", contract), fmt.Sprintf("@contract\t%d\n%s\tuser\tUser\t%s.{$DOMAIN}\n", contract, staffHarnessApp, staffHarnessApp))
	}
	v2 := manifest(2)
	start := func(seed []byte, file string) (*Server, error) {
		cfg := *base.cfg
		cfg.SigningKeyMLDSA87, cfg.SigningKeysFileMLDSA87 = seed, file
		cfg.AppRolesFile = v2
		return New(&cfg, base.store, sender)
	}
	cases := []struct {
		name    string
		seed    []byte
		file    string
		refused []string
	}{
		{"no key, no file", nil, "", nil},
		{"a key the file lists", testMLDSASeedBytes(t), write("ours.pub", "# rotation: old then new\n"+otherLine+"\n"+ourLine+"\n"), nil},
		{"a key, no file", testMLDSASeedBytes(t), "",
			[]string{"AUTH_SIGNING_KEYS_FILE_ML_DSA_87 is not", "published before", ourLine}},
		{"no key, a file", nil, write("other.pub", otherLine+"\n"),
			[]string{"AUTH_SIGNING_KEYS_FILE_ML_DSA_87 is set but AUTH_SIGNING_KEY_ML_DSA_87 is empty", filepath.Join(dir, "other.pub")}},
		{"a key the file does not list", testMLDSASeedBytes(t), write("other2.pub", otherLine+"\n"),
			[]string{"does not list the public half of AUTH_SIGNING_KEY_ML_DSA_87", ourLine}},
		{"an empty file", testMLDSASeedBytes(t), write("empty.pub", ""), []string{"does not list"}},
		{"an Ed25519 key file", testMLDSASeedBytes(t), write("ed.pub", testSigningKid+" "+testSigningX+"\n"), []string{"AUTH_SIGNING_KEYS_FILE_ML_DSA_87", "line 1", "2592 bytes"}},
		{"a kid that is not its key's", testMLDSASeedBytes(t), write("swapped.pub", strings.Fields(otherLine)[0]+" "+strings.Fields(ourLine)[1]+"\n"), []string{"not the thumbprint"}},
		{"a missing file", testMLDSASeedBytes(t), filepath.Join(dir, "missing.pub"), []string{"AUTH_SIGNING_KEYS_FILE_ML_DSA_87"}},
		{"a short seed", []byte{1, 2, 3}, write("ours2.pub", ourLine+"\n"), []string{"AUTH_SIGNING_KEY_ML_DSA_87", "32-byte seed"}},
	}
	// Guard contract 1, or none: the catalogue may pass a client's header.
	for _, m := range []string{manifest(1), base.cfg.AppRolesFile} {
		cfg := *base.cfg
		cfg.SigningKeyMLDSA87, cfg.SigningKeysFileMLDSA87 = testMLDSASeedBytes(t), write("contract.pub", ourLine+"\n")
		cfg.AppRolesFile = m
		if _, err := New(&cfg, base.store, sender); err == nil || !strings.Contains(err.Error(), "needs 2") || !strings.Contains(err.Error(), "Copy deploy/auth.caddy") {
			t.Errorf("an ML-DSA-87 key with %s: %v, want a refusal for the guard contract", filepath.Base(m), err)
		}
	}
	for _, tc := range cases {
		srv, err := start(tc.seed, tc.file)
		if tc.refused == nil {
			if err != nil {
				t.Errorf("%s: refused: %v", tc.name, err)
				continue
			}
			if (srv.mldsa != nil) != (tc.seed != nil) {
				t.Errorf("%s: ML-DSA signer %v", tc.name, srv.mldsa)
			}
			if srv.mldsa != nil && srv.mldsa.Signer().KID() != testMLDSAKid {
				t.Errorf("%s: kid %s, want RFC 9964's %s", tc.name, srv.mldsa.Signer().KID(), testMLDSAKid)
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
		if strings.Contains(err.Error(), testMLDSASeed[:16]) && tc.name != "a short seed" {
			t.Errorf("%s: the refusal quotes the private key", tc.name)
		}
	}
}

// The start log says that the gateway also signs with ML-DSA-87, with which
// key and which file lists it, and says nothing of ML-DSA without the key.
func TestMLDSASigningKeyStartLog(t *testing.T) {
	srv, _ := testServer(t)
	var got []string
	logf := func(f string, a ...any) { got = append(got, fmt.Sprintf(f, a...)) }
	srv.logSigner(logf)
	if strings.Contains(strings.Join(got, "\n"), "ML-DSA") {
		t.Errorf("without the key, the log mentions ML-DSA: %q", got)
	}
	got = nil
	withMLDSASigner(t, srv)
	srv.cfg.SigningKeysFileMLDSA87 = "/etc/vps-auth/signing-keys-ml-dsa-87.pub"
	srv.logSigner(logf)
	if !strings.Contains(strings.Join(got, "\n"), "also signs Remote-Assertion-ML-DSA-87 with key "+testMLDSAKid+", which /etc/vps-auth/signing-keys-ml-dsa-87.pub lists") {
		t.Errorf("log %q", got)
	}
}

// The ML-DSA signer is part of /verify's answer only when the key is set;
// the note's lifetime is the Ed25519 assertion's.
func TestMLDSANoteLifetime(t *testing.T) {
	if assertion.Lifetime != 60*time.Second || assertion.NoteReuse != 15*time.Second || assertion.NoteCacheSize != 1024 {
		t.Errorf("lifetime %v, reuse %v, size %d", assertion.Lifetime, assertion.NoteReuse, assertion.NoteCacheSize)
	}
}

// The header's constant is the canonical form of the contract's name, so
// that Go's header lookups find it and Caddy's response-header placeholder,
// which matches the canonical form alone, copies it.
func TestMLDSAHeaderNameIsCanonical(t *testing.T) {
	if http.CanonicalHeaderKey(headerAssertionMLDSA87) != headerAssertionMLDSA87 || !strings.EqualFold(headerAssertionMLDSA87, "Remote-Assertion-ML-DSA-87") {
		t.Errorf("%q is not the canonical form of Remote-Assertion-ML-DSA-87", headerAssertionMLDSA87)
	}
}
