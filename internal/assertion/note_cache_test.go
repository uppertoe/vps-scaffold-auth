package assertion

import (
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testCache(t *testing.T) *NoteCache {
	t.Helper()
	s, err := NewMLDSASigner(make([]byte, 32), "https://auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	return NewNoteCache(s)
}

// noteClaims verifies tok under the cache's key and returns its claims.
func noteClaims(t *testing.T, c *NoteCache, tok string) Claims {
	t.Helper()
	p := strings.Split(tok, ".")
	sig, _ := b64.DecodeString(p[2])
	pub, _ := mldsa.NewPublicKey(mldsa.MLDSA87(), c.Signer().PublicKey())
	if err := mldsa.Verify(pub, []byte(p[0]+"."+p[1]), sig, nil); err != nil {
		t.Fatalf("the note does not verify: %v", err)
	}
	var cl Claims
	raw, _ := b64.DecodeString(p[1])
	if err := json.Unmarshal(raw, &cl); err != nil {
		t.Fatal(err)
	}
	return cl
}

// The same claims within the reuse window give the same note, byte for byte.
// Any change to a claim the headers repeat (the app, the identity, the roles
// or the kind of reader) gives a new note whose claims are the new values,
// and the earlier note is still the one sent for the earlier values.
func TestNoteCacheKeyIsTheClaims(t *testing.T) {
	c := testCache(t)
	now := time.Unix(1_800_000_000, 0)
	first := mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", "", now))
	if again := mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", "", now.Add(10*time.Second))); again != first {
		t.Fatal("the same claims 10 seconds later were signed again")
	}
	changes := []struct {
		name                    string
		aud, sub, roles, reader string
	}{
		{"a role given", "caffeine", "amy@example.com", "user,admin", "person"},
		{"a role taken", "caffeine", "amy@example.com", "", "person"},
		{"another app", "nd", "amy@example.com", "user", "person"},
		{"another person", "caffeine", "bob@example.com", "user", "person"},
		{"another kind of reader", "caffeine", "amy@example.com", "user", "card"},
	}
	for _, ch := range changes {
		tok := mustMint(c.Mint(ch.aud, ch.sub, ch.roles, ch.reader, "", now.Add(10*time.Second)))
		if tok == first {
			t.Errorf("%s: the cached note was sent", ch.name)
			continue
		}
		cl := noteClaims(t, c, tok)
		if cl.Aud != ch.aud || cl.Sub != ch.sub || cl.Roles != ch.roles || cl.Reader != ch.reader {
			t.Errorf("%s: claims %+v", ch.name, cl)
		}
	}
	if again := mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", "", now.Add(20*time.Second))); again != first {
		t.Error("the first claims' note was lost when other claims were signed")
	}
}

// A note is reused while at least 15 of its 60 seconds are left, and signed
// afresh once fewer are left, or when the clock is earlier than its iat.
func TestNoteCacheReuseWindow(t *testing.T) {
	c := testCache(t)
	now := time.Unix(1_800_000_000, 0)
	first := mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", "", now))
	if got := mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", "", now.Add(45*time.Second))); got != first {
		t.Error("with exactly 15 seconds left, the note was signed again")
	}
	later := mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", "", now.Add(45*time.Second+time.Millisecond)))
	if later == first {
		t.Fatal("with less than 15 seconds left, the note was sent again")
	}
	if cl := noteClaims(t, c, later); cl.Iat != now.Unix()+45 || cl.Exp != now.Unix()+105 {
		t.Errorf("the new note's iat %d, exp %d", cl.Iat, cl.Exp)
	}
	if got := mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", "", now.Add(50*time.Second))); got != later {
		t.Error("the new note was not kept")
	}
	if got := mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", "", now.Add(44*time.Second))); got == later {
		t.Error("a note was sent at a time before its iat")
	}
}

// The cache holds at most NoteCacheSize notes. When it is full of fresh
// notes, a new identity is signed and not stored; once notes expire, they
// are swept to make room.
func TestNoteCacheIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("signs over a thousand notes")
	}
	c := testCache(t)
	now := time.Unix(1_800_000_000, 0)
	for i := range NoteCacheSize {
		mustMint(c.Mint("caffeine", fmt.Sprintf("p%d@example.com", i), "user", "person", "", now))
	}
	if c.Len() != NoteCacheSize {
		t.Fatalf("%d notes after %d identities", c.Len(), NoteCacheSize)
	}
	extra := mustMint(c.Mint("caffeine", "extra@example.com", "user", "person", "", now))
	if c.Len() != NoteCacheSize {
		t.Errorf("a full cache grew to %d", c.Len())
	}
	if cl := noteClaims(t, c, extra); cl.Sub != "extra@example.com" {
		t.Errorf("the unstored note's claims %+v", cl)
	}
	if again := mustMint(c.Mint("caffeine", "extra@example.com", "user", "person", "", now)); again == extra {
		t.Error("the note signed while the cache was full was stored")
	}
	// A note already held is replaced in place when it is renewed.
	mustMint(c.Mint("caffeine", "p0@example.com", "user", "person", "", now.Add(46*time.Second)))
	if c.Len() != NoteCacheSize {
		t.Errorf("renewing a held note left %d", c.Len())
	}
	// Every note but p0's has expired 60 seconds on: a new identity sweeps
	// them out and is stored.
	late := now.Add(61 * time.Second)
	tok := mustMint(c.Mint("caffeine", "late@example.com", "user", "person", "", late))
	if c.Len() != 2 {
		t.Errorf("after the sweep, %d notes, want p0's and the new one", c.Len())
	}
	if again := mustMint(c.Mint("caffeine", "late@example.com", "user", "person", "", late)); again != tok {
		t.Error("the note signed after the sweep was not stored")
	}
}

// Concurrent misses for the same claims sign once, and every caller gets
// that one note; misses for other claims sign on their own.
func TestNoteCacheSignsOnceForConcurrentMisses(t *testing.T) {
	c := testCache(t)
	var signs atomic.Int32
	release := make(chan struct{})
	sign := c.mint
	c.mint = func(aud, sub, roles, reader, tenant string, now time.Time) (string, error) {
		signs.Add(1)
		<-release
		return sign(aud, sub, roles, reader, tenant, now)
	}
	now := time.Unix(1_800_000_000, 0)
	const callers = 32
	toks := make(chan string, callers+1)
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() { toks <- mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", "", now)) })
	}
	wg.Go(func() { toks <- mustMint(c.Mint("caffeine", "bob@example.com", "user", "person", "", now)) })
	// Wait until every caller is either signing or waiting on a flight.
	deadline := time.Now().Add(5 * time.Second)
	for signs.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(toks)
	seen := map[string]int{}
	for tok := range toks {
		seen[tok]++
	}
	if got := signs.Load(); got != 2 {
		t.Errorf("%d signatures for two sets of claims, want 2", got)
	}
	if len(seen) != 2 {
		t.Errorf("%d distinct notes, want 2", len(seen))
	}
	for _, n := range seen {
		if n != callers && n != 1 {
			t.Errorf("a note went to %d callers", n)
		}
	}
}

// A flight whose signing panics leaves no waiter stuck and no flight behind.
func TestNoteCacheFlightThatPanics(t *testing.T) {
	c := testCache(t)
	sign := c.mint
	c.mint = func(string, string, string, string, string, time.Time) (string, error) { panic("signing failed") }
	func() {
		defer func() { _ = recover() }()
		mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", "", time.Unix(1_800_000_000, 0)))
	}()
	c.mint = sign
	if len(c.flights) != 0 {
		t.Fatal("a failed flight was left behind")
	}
	if tok := mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", "", time.Unix(1_800_000_000, 0))); tok == "" {
		t.Fatal("no note after a failed flight")
	}
}
