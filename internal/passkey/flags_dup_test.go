package passkey

import (
	"crypto/sha256"
	"errors"
	"testing"
)

// The backed-up flag without the backup-eligible flag is malformed
// (WebAuthn Level 3, sections 7.1 and 7.2) and refused in both ceremonies,
// which share parseAuthData.
func TestBackupStateNeedsBackupEligibility(t *testing.T) {
	rp := RelyingParty{ID: "auth.example.com", Origin: "https://auth.example.com"}
	head := func(flags byte) []byte {
		h := sha256.Sum256([]byte(rp.ID))
		return append(append(h[:], flags), 0, 0, 0, 1)
	}
	for _, c := range []struct {
		name  string
		flags byte
		ok    bool
	}{
		{"UP UV", flagUP | flagUV, true},
		{"UP UV BE", flagUP | flagUV | flagBE, true},
		{"UP UV BE BS", flagUP | flagUV | flagBE | flagBS, true},
		{"UP UV BS without BE", flagUP | flagUV | flagBS, false},
	} {
		_, err := rp.parseAuthData(head(c.flags))
		if c.ok && err != nil {
			t.Errorf("%s: %v, want accepted", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrAuthData) {
			t.Errorf("%s: %v, want ErrAuthData", c.name, err)
		}
	}
}

// A client data member named twice is refused, whichever copy would match.
func TestClientDataMemberNamedTwiceIsRefused(t *testing.T) {
	rp := RelyingParty{ID: "auth.example.com", Origin: "https://auth.example.com"}
	ch := []byte("challenge-bytes")
	good := `{"type":"webauthn.get","challenge":"Y2hhbGxlbmdlLWJ5dGVz","origin":"https://auth.example.com"}`
	if err := rp.checkClientData([]byte(good), "webauthn.get", ch); err != nil {
		t.Fatalf("ordinary client data refused: %v", err)
	}
	for _, raw := range []string{
		`{"type":"webauthn.get","challenge":"Y2hhbGxlbmdlLWJ5dGVz","origin":"https://evil.example","origin":"https://auth.example.com"}`,
		`{"type":"webauthn.get","challenge":"Y2hhbGxlbmdlLWJ5dGVz","origin":"https://auth.example.com","origin":"https://auth.example.com"}`,
		`{"type":"webauthn.create","type":"webauthn.get","challenge":"Y2hhbGxlbmdlLWJ5dGVz","origin":"https://auth.example.com"}`,
		`{"type":"webauthn.get","challenge":"Y2hhbGxlbmdlLWJ5dGVz","origin":"https://auth.example.com","extra":1,"extra":2}`,
	} {
		if err := rp.checkClientData([]byte(raw), "webauthn.get", ch); !errors.Is(err, ErrClientData) {
			t.Errorf("%s: %v, want ErrClientData", raw, err)
		}
	}
}
