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

// teamRule is the team's format as the app identity contract states it.
// ValidTeam must agree with it on every input.
var teamRule = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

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

func teamSigners(t *testing.T) (*Signer, *MLDSASigner, *NoteCache) {
	t.Helper()
	ed, err := NewSigner(rfcSeed(t), "https://auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	c := testCache(t)
	return ed, c.Signer(), c
}

// A note from a session with no team has no team key at all: not "",
// not null. This is what the standard build sends for every session.
func TestNoTeamLeavesTheClaimOut(t *testing.T) {
	ed, ml, c := teamSigners(t)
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
			if v, ok := rawClaims(t, tok)["team"]; ok {
				t.Errorf("%s note for a %s carries team %s; want no team key", name, reader, v)
			}
		}
	}
}

// A session's team is in both notes, byte for byte, and in the cached
// note too.
func TestTeamIsInBothNotes(t *testing.T) {
	ed, ml, c := teamSigners(t)
	now := time.Unix(1_800_000_000, 0)
	const team = "wk4q7zabcdefghijklmnopqrst"
	edTok := mustMint(ed.Mint("caffeine", "alex.morgan.k4q7za@demo.example.invalid", "user", "person", team, now))
	_, cl := verify(t, edTok, ed.PublicKey())
	if cl["team"] != team {
		t.Errorf("EdDSA team = %v, want %q", cl["team"], team)
	}
	for name, tok := range map[string]string{
		"ML-DSA-87":     mustMint(ml.Mint("caffeine", "alex.morgan.k4q7za@demo.example.invalid", "user", "person", team, now)),
		"ML-DSA cached": mustMint(c.Mint("caffeine", "alex.morgan.k4q7za@demo.example.invalid", "user", "person", team, now)),
	} {
		if got := noteClaims(t, c, tok).Team; got != team {
			t.Errorf("%s team = %q, want %q", name, got, team)
		}
		if got := string(rawClaims(t, tok)["team"]); got != `"`+team+`"` {
			t.Errorf("%s raw team = %s", name, got)
		}
	}
	if got := string(rawClaims(t, edTok)["team"]); got != `"`+team+`"` {
		t.Errorf("EdDSA raw team = %s", got)
	}
}

// badTeams are values Mint must refuse: each would let a team be read
// as a number, as another team, or as more than one header value.
var badTeams = []string{
	"0abc", "0100", "100", "1e2", "Abc", "aBc", "-a", "_a",
	"a" + strings.Repeat("b", 64), // 65 bytes
	"a b", "a\r\nX-Evil: 1", "a\x00", "a\n", "a.b", "a/b", "a:b", "a+b",
	"\u0430bc", // Cyrillic а
	"abc\u200b", "\uff41bc",
	"{http.reverse_proxy.header.Remote-Team}",
	" a", "a ",
}

// Mint refuses a bad team in both signers and the cache, signs nothing,
// and caches nothing.
func TestMintRefusesABadTeam(t *testing.T) {
	ed, ml, c := teamSigners(t)
	now := time.Unix(1_800_000_000, 0)
	for _, bad := range badTeams {
		if tok, err := ed.Mint("caffeine", "amy@example.com", "user", "person", bad, now); !errors.Is(err, ErrTeam) || tok != "" {
			t.Errorf("EdDSA Mint(team %q) = %q, %v; want ErrTeam and no note", bad, tok, err)
		}
		if tok, err := ml.Mint("caffeine", "amy@example.com", "user", "person", bad, now); !errors.Is(err, ErrTeam) || tok != "" {
			t.Errorf("ML-DSA Mint(team %q) = %q, %v; want ErrTeam and no note", bad, tok, err)
		}
		if tok, err := c.Mint("caffeine", "amy@example.com", "user", "person", bad, now); !errors.Is(err, ErrTeam) || tok != "" {
			t.Errorf("cache Mint(team %q) = %q, %v; want ErrTeam and no note", bad, tok, err)
		}
	}
	if c.Len() != 0 {
		t.Errorf("the cache holds %d notes after only refusals", c.Len())
	}
	for _, good := range []string{"a", "w", "wk4q7z", "a-b_c9", "a" + strings.Repeat("9", 63)} {
		if _, err := ed.Mint("caffeine", "amy@example.com", "user", "person", good, now); err != nil {
			t.Errorf("Mint(team %q): %v", good, err)
		}
	}
}

// ValidTeam agrees with the contract's regular expression on any input.
func FuzzValidTeam(f *testing.F) {
	for _, s := range append(badTeams, "", "a", "w0", "a-b_c9", strings.Repeat("a", 64)) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got, want := ValidTeam(s), teamRule.MatchString(s); got != want {
			t.Fatalf("ValidTeam(%q) = %v, the contract's rule says %v", s, got, want)
		}
		if ValidTeam(s) && strings.ContainsAny(s, "\r\n\x00 {}") {
			t.Fatalf("ValidTeam(%q) admits a separator", s)
		}
	})
}

// Two sessions alike in every claim but the team never share a note,
// whether the notes are signed one after the other or at the same moment
// (the single flight).
func TestNoteCacheKeysOnTheTeam(t *testing.T) {
	c := testCache(t)
	now := time.Unix(1_800_000_000, 0)
	const sub = "amy@example.com"
	a := mustMint(c.Mint("caffeine", sub, "user", "person", "wone", now))
	b := mustMint(c.Mint("caffeine", sub, "user", "person", "wtwo", now))
	none := mustMint(c.Mint("caffeine", sub, "user", "person", "", now))
	if a == b || a == none || b == none {
		t.Fatal("two teams, or a team and none, shared a cached note")
	}
	if got := noteClaims(t, c, b).Team; got != "wtwo" {
		t.Errorf("the second team's note names %q", got)
	}
	if _, ok := rawClaims(t, none)["team"]; ok {
		t.Error("the note with no team carries one")
	}

	// At the same moment: the first signs for each team while the
	// others wait on its flight. Each caller must get its own team.
	c = testCache(t)
	release := make(chan struct{})
	sign := c.mint
	c.mint = func(aud, sub, roles, reader, team string, now time.Time) (string, error) {
		<-release
		return sign(aud, sub, roles, reader, team, now)
	}
	teams := []string{"wone", "wtwo", "wthree", ""}
	type got struct{ want, tok string }
	out := make(chan got, 16*len(teams))
	var wg sync.WaitGroup
	for range 16 {
		for _, tn := range teams {
			wg.Go(func() { out <- got{tn, mustMint(c.Mint("caffeine", sub, "user", "person", tn, now))} })
		}
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(out)
	for g := range out {
		if have := noteClaims(t, c, g.tok).Team; have != g.want {
			t.Fatalf("a caller for team %q was sent a note for %q", g.want, have)
		}
	}
}

// The Ed25519 note with a team still verifies under the signer's key.
func TestTeamNoteVerifies(t *testing.T) {
	ed, _, _ := teamSigners(t)
	tok := mustMint(ed.Mint("caffeine", "amy@example.com", "user", "person", "wabc", time.Unix(1_800_000_000, 0)))
	p := strings.Split(tok, ".")
	sig, _ := b64.DecodeString(p[2])
	if !ed25519.Verify(ed.PublicKey(), []byte(p[0]+"."+p[1]), sig) {
		t.Fatal("the note does not verify")
	}
}

// While Circuit still reads the claim's old name, every note signs tenant
// beside team with the same value, and leaves both out when there is no
// team. tenant goes when Circuit reads team (teams step 5).
func TestTenantIsSignedBesideTeam(t *testing.T) {
	ed, ml, c := teamSigners(t)
	now := time.Unix(1_800_000_000, 0)
	for _, team := range []string{"", "night-handover"} {
		notes := map[string]string{
			"EdDSA":         mustMint(ed.Mint("caffeine", "amy@example.com", "user", "person", team, now)),
			"ML-DSA-87":     mustMint(ml.Mint("caffeine", "amy@example.com", "user", "person", team, now)),
			"ML-DSA cached": mustMint(c.Mint("caffeine", "amy@example.com", "user", "person", team, now)),
		}
		for name, tok := range notes {
			m := rawClaims(t, tok)
			tm, hasTeam := m["team"]
			tn, hasTenant := m["tenant"]
			if team == "" {
				if hasTeam || hasTenant {
					t.Errorf("%s with no team carries team %s, tenant %s; want neither key", name, tm, tn)
				}
				continue
			}
			want := `"` + team + `"`
			if string(tm) != want || string(tn) != want {
				t.Errorf("%s: team = %s, tenant = %s; want both %s", name, tm, tn, want)
			}
		}
	}
}
