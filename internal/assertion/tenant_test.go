package assertion

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// tenantRule is the tenant's format as the app identity contract states it.
// ValidTenant must agree with it on every input.
var tenantRule = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// rawClaims is a note's claims as raw JSON keys, so a test can tell a
// missing key from one that is empty or null.
func rawClaims(t *testing.T, tok string) map[string]json.RawMessage {
	t.Helper()
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		t.Fatalf("not a compact JWS: %q", tok)
	}
	raw, err := b64.DecodeString(p[1])
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func tenantSigners(t *testing.T) (*Signer, *MLDSASigner, *NoteCache) {
	t.Helper()
	ed, err := NewSigner(rfcSeed(t), "https://auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	c := testCache(t)
	return ed, c.Signer(), c
}

// A note from a session with no workspace has no tenant key at all: not "",
// not null. This is what the standard build sends for every session.
func TestNoTenantLeavesTheClaimOut(t *testing.T) {
	ed, ml, c := tenantSigners(t)
	now := time.Unix(1_800_000_000, 0)
	for _, reader := range []string{"person", "card", "guest", "member", "network", "smoke"} {
		sub := "amy@example.com"
		if reader == "network" {
			sub = ""
		}
		notes := map[string]string{
			"EdDSA":         mustMint(ed.Mint("caffeine", sub, "user", reader, "", now)),
			"ML-DSA-87":     mustMint(ml.Mint("caffeine", sub, "user", reader, "", now)),
			"ML-DSA cached": mustMint(c.Mint("caffeine", sub, "user", reader, "", now)),
		}
		for name, tok := range notes {
			if v, ok := rawClaims(t, tok)["tenant"]; ok {
				t.Errorf("%s note for a %s carries tenant %s; want no tenant key", name, reader, v)
			}
		}
	}
}

// A session's tenant is in both notes, byte for byte, and in the cached
// note too.
func TestTenantIsInBothNotes(t *testing.T) {
	ed, ml, c := tenantSigners(t)
	now := time.Unix(1_800_000_000, 0)
	const tenant = "wk4q7zabcdefghijklmnopqrst"
	edTok := mustMint(ed.Mint("caffeine", "alex.morgan.k4q7za@demo.example.invalid", "user", "person", tenant, now))
	_, cl := verify(t, edTok, ed.PublicKey())
	if cl["tenant"] != tenant {
		t.Errorf("EdDSA tenant = %v, want %q", cl["tenant"], tenant)
	}
	for name, tok := range map[string]string{
		"ML-DSA-87":     mustMint(ml.Mint("caffeine", "alex.morgan.k4q7za@demo.example.invalid", "user", "person", tenant, now)),
		"ML-DSA cached": mustMint(c.Mint("caffeine", "alex.morgan.k4q7za@demo.example.invalid", "user", "person", tenant, now)),
	} {
		if got := noteClaims(t, c, tok).Tenant; got != tenant {
			t.Errorf("%s tenant = %q, want %q", name, got, tenant)
		}
		if got := string(rawClaims(t, tok)["tenant"]); got != `"`+tenant+`"` {
			t.Errorf("%s raw tenant = %s", name, got)
		}
	}
	if got := string(rawClaims(t, edTok)["tenant"]); got != `"`+tenant+`"` {
		t.Errorf("EdDSA raw tenant = %s", got)
	}
}

// badTenants are values Mint must refuse: each would let a workspace be read
// as a number, as another workspace, or as more than one header value.
var badTenants = []string{
	"0abc", "0100", "100", "1e2", "Abc", "aBc", "-a", "_a",
	"a" + strings.Repeat("b", 64), // 65 bytes
	"a b", "a\r\nX-Evil: 1", "a\x00", "a\n", "a.b", "a/b", "a:b", "a+b",
	"\u0430bc", // Cyrillic а
	"abc\u200b", "\uff41bc",
	"{http.reverse_proxy.header.Remote-Tenant}",
	" a", "a ",
}

// Mint refuses a bad tenant in both signers and the cache, signs nothing,
// and caches nothing.
func TestMintRefusesABadTenant(t *testing.T) {
	ed, ml, c := tenantSigners(t)
	now := time.Unix(1_800_000_000, 0)
	for _, bad := range badTenants {
		if tok, err := ed.Mint("caffeine", "amy@example.com", "user", "person", bad, now); !errors.Is(err, ErrTenant) || tok != "" {
			t.Errorf("EdDSA Mint(tenant %q) = %q, %v; want ErrTenant and no note", bad, tok, err)
		}
		if tok, err := ml.Mint("caffeine", "amy@example.com", "user", "person", bad, now); !errors.Is(err, ErrTenant) || tok != "" {
			t.Errorf("ML-DSA Mint(tenant %q) = %q, %v; want ErrTenant and no note", bad, tok, err)
		}
		if tok, err := c.Mint("caffeine", "amy@example.com", "user", "person", bad, now); !errors.Is(err, ErrTenant) || tok != "" {
			t.Errorf("cache Mint(tenant %q) = %q, %v; want ErrTenant and no note", bad, tok, err)
		}
	}
	if c.Len() != 0 {
		t.Errorf("the cache holds %d notes after only refusals", c.Len())
	}
	for _, good := range []string{"a", "w", "wk4q7z", "a-b_c9", "a" + strings.Repeat("9", 63)} {
		if _, err := ed.Mint("caffeine", "amy@example.com", "user", "person", good, now); err != nil {
			t.Errorf("Mint(tenant %q): %v", good, err)
		}
	}
}

// ValidTenant agrees with the contract's regular expression on any input.
func FuzzValidTenant(f *testing.F) {
	for _, s := range append(badTenants, "", "a", "w0", "a-b_c9", strings.Repeat("a", 64)) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := ValidTenant(s), tenantRule.MatchString(s); got != want {
			t.Fatalf("ValidTenant(%q) = %v, the contract's rule says %v", s, got, want)
		}
		if ValidTenant(s) && strings.ContainsAny(s, "\r\n\x00 {}") {
			t.Fatalf("ValidTenant(%q) admits a separator", s)
		}
	})
}

// Two sessions alike in every claim but the tenant never share a note,
// whether the notes are signed one after the other or at the same moment
// (the single flight).
func TestNoteCacheKeysOnTheTenant(t *testing.T) {
	c := testCache(t)
	now := time.Unix(1_800_000_000, 0)
	const sub = "amy@example.com"
	a := mustMint(c.Mint("caffeine", sub, "user", "person", "wone", now))
	b := mustMint(c.Mint("caffeine", sub, "user", "person", "wtwo", now))
	none := mustMint(c.Mint("caffeine", sub, "user", "person", "", now))
	if a == b || a == none || b == none {
		t.Fatal("two tenants, or a tenant and none, shared a cached note")
	}
	if got := noteClaims(t, c, b).Tenant; got != "wtwo" {
		t.Errorf("the second workspace's note names %q", got)
	}
	if _, ok := rawClaims(t, none)["tenant"]; ok {
		t.Error("the note with no tenant carries one")
	}

	// At the same moment: the first signs for each tenant while the
	// others wait on its flight. Each caller must get its own tenant.
	c = testCache(t)
	release := make(chan struct{})
	sign := c.mint
	c.mint = func(aud, sub, roles, reader, tenant string, now time.Time) (string, error) {
		<-release
		return sign(aud, sub, roles, reader, tenant, now)
	}
	tenants := []string{"wone", "wtwo", "wthree", ""}
	type got struct{ want, tok string }
	out := make(chan got, 16*len(tenants))
	var wg sync.WaitGroup
	for range 16 {
		for _, tn := range tenants {
			wg.Go(func() { out <- got{tn, mustMint(c.Mint("caffeine", sub, "user", "person", tn, now))} })
		}
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(out)
	for g := range out {
		if have := noteClaims(t, c, g.tok).Tenant; have != g.want {
			t.Fatalf("a caller for tenant %q was sent a note for %q", g.want, have)
		}
	}
}

// The Ed25519 note with a tenant still verifies under the signer's key.
func TestTenantNoteVerifies(t *testing.T) {
	ed, _, _ := tenantSigners(t)
	tok := mustMint(ed.Mint("caffeine", "amy@example.com", "user", "person", "wabc", time.Unix(1_800_000_000, 0)))
	p := strings.Split(tok, ".")
	sig, _ := b64.DecodeString(p[2])
	if !ed25519.Verify(ed.PublicKey(), []byte(p[0]+"."+p[1]), sig) {
		t.Fatal("the note does not verify")
	}
}
