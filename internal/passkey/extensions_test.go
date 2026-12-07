package passkey_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/uppertoe/vps-scaffold-auth/internal/passkey"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
)

// What may follow the head of the authenticator data at sign-in, or the COSE
// key at registration (WebAuthn §6.1): nothing when the extensions flag is
// clear, and exactly one CBOR map when it is set. A real registration sends
// one: Chrome with a YubiKey 5Ci writes {"credProtect": 2} after the COSE key
// (Teleport issue 31187, go-webauthn issue 178), which TestYubiKeyCredProtect
// runs.

const flagED = 0x80

func cborOf(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// nested is depth maps, each the only value of the one before.
func nested(depth int) []byte {
	var b []byte
	for range depth {
		b = append(b, 0xa1, 0x61, 'a')
	}
	return append(b, 0x01)
}

type tailCase struct {
	name string
	ed   bool
	tail []byte
}

// logged is what the refusal's text must name, so that the operator log
// tells a refused tail apart from a refusal for another host.
func (c tailCase) logged() string {
	if c.ed {
		return "extension data"
	}
	return "without the extensions flag"
}

// acceptedTails are well formed: nothing with the flag clear, or one map of
// extension outputs with it set.
func acceptedTails(t *testing.T) []tailCase {
	return []tailCase{
		{"flag clear, nothing after", false, nil},
		{"flag set, an empty map", true, []byte{0xa0}},
		{"flag set, credProtect", true, cborOf(t, map[string]any{"credProtect": 2})},
		{"flag set, credProps", true, cborOf(t, map[string]any{"credProps": map[string]any{"rk": true}})},
		{"flag set, hmac-secret", true, cborOf(t, map[string]any{"hmac-secret": bytes.Repeat([]byte{7}, 32)})},
		{"flag set, two extensions", true, cborOf(t, map[string]any{"credProtect": 2, "hmac-secret": true})},
	}
}

// refusedTails are every other shape, including those the finding named.
func refusedTails(t *testing.T) []tailCase {
	credProtect := cborOf(t, map[string]any{"credProtect": 2})
	return []tailCase{
		{"flag clear, a valid map after", false, credProtect},
		{"flag clear, an empty map after", false, []byte{0xa0}},
		{"flag clear, two maps after", false, []byte{0xa0, 0xa0}},
		{"flag clear, garbage after", false, []byte{0xff, 0xff}},
		{"flag clear, one zero byte after", false, []byte{0x00}},
		{"flag set, ff ff (not CBOR)", true, []byte{0xff, 0xff}},
		{"flag set, nothing after", true, nil},
		{"flag set, two maps", true, []byte{0xa0, 0xa0}},
		{"flag set, a map then a byte", true, append(bytes.Clone(credProtect), 0x00)},
		{"flag set, a map cut short", true, credProtect[:len(credProtect)-1]},
		{"flag set, an integer", true, []byte{0x01}},
		{"flag set, an array", true, []byte{0x80}},
		{"flag set, null", true, []byte{0xf6}},
		{"flag set, undefined", true, []byte{0xf7}},
		{"flag set, a byte string", true, []byte{0x41, 0xa0}},
		{"flag set, an indefinite-length map", true, []byte{0xbf, 0xff}},
		{"flag set, a tagged map", true, []byte{0xd8, 0x18, 0xa0}},
		{"flag set, an extension named twice", true, append([]byte{0xa2}, append(credProtect[1:], credProtect[1:]...)...)},
		{"flag set, an integer key", true, []byte{0xa1, 0x01, 0x02}},
		{"flag set, a duplicate key nested", true, []byte{0xa1, 0x61, 'a', 0xa2, 0x61, 'b', 0x01, 0x61, 'b', 0x02}},
		{"flag set, nested five deep", true, nested(5)},
		{"flag set, nested ten thousand deep", true, nested(10000)},
		{"flag set, seventeen extensions", true, cborOf(t, func() map[string]int {
			m := map[string]int{}
			for i := range 17 {
				m[string(rune('a'+i))] = i
			}
			return m
		}())},
		{"flag set, a map claiming 2^32 pairs", true, []byte{0xbb, 0, 0, 0, 1, 0, 0, 0, 0}},
		{"flag set, a value claiming 2^62 bytes", true, []byte{0xa1, 0x61, 'a', 0x5b, 0x40, 0, 0, 0, 0, 0, 0, 0}},
		{"flag set, an array claiming 2^32 elements", true, []byte{0xa1, 0x61, 'a', 0x9b, 0, 0, 0, 1, 0, 0, 0, 0}},
	}
}

func registerWithTail(c tailCase) (passkey.Registration, []byte) {
	a := passkeytest.New()
	if c.ed {
		a.Flags |= flagED
	}
	ch := challenge()
	r := a.Register(rp.ID, rp.Origin, ch, []byte("handle"))
	r.AuthenticatorData = append(r.AuthenticatorData, c.tail...)
	return r, ch
}

func signInWithTail(c tailCase) (passkey.Assertion, []byte, []byte) {
	a := passkeytest.New()
	flags := a.Flags
	if c.ed {
		flags |= flagED
	}
	ch := challenge()
	as := a.SignWith(append(a.Head(rp.ID, flags), c.tail...), passkeytest.ClientData("webauthn.get", ch, rp.Origin))
	return as, ch, a.SPKI()
}

func TestAuthDataTailAccepted(t *testing.T) {
	for _, c := range acceptedTails(t) {
		r, ch := registerWithTail(c)
		if _, err := rp.VerifyRegistration(r, ch); err != nil {
			t.Errorf("register, %s: %v, want accepted", c.name, err)
		}
		as, ch, key := signInWithTail(c)
		if _, err := rp.VerifyAssertion(as, ch, passkey.AlgES256, key, 0); err != nil {
			t.Errorf("sign-in, %s: %v, want accepted", c.name, err)
		}
	}
}

// Each refused shape is refused with ErrAuthData in both ceremonies, the
// sign-in's bytes signed by the registered key, and quickly: the depth and
// size limits refuse before anything large is allocated or walked.
func TestAuthDataTailRefused(t *testing.T) {
	for _, c := range refusedTails(t) {
		r, ch := registerWithTail(c)
		start := time.Now()
		_, err := rp.VerifyRegistration(r, ch)
		if !errors.Is(err, passkey.ErrAuthData) || !strings.Contains(fmt.Sprint(err), c.logged()) {
			t.Errorf("register, %s: %v, want ErrAuthData naming %q", c.name, err, c.logged())
		}
		if d := time.Since(start); d > 250*time.Millisecond {
			t.Errorf("register, %s: took %v", c.name, d)
		}
		as, ch, key := signInWithTail(c)
		start = time.Now()
		_, err = rp.VerifyAssertion(as, ch, passkey.AlgES256, key, 0)
		if !errors.Is(err, passkey.ErrAuthData) || !strings.Contains(fmt.Sprint(err), c.logged()) {
			t.Errorf("sign-in, %s: %v, want ErrAuthData naming %q", c.name, err, c.logged())
		}
		if d := time.Since(start); d > 250*time.Millisecond {
			t.Errorf("sign-in, %s: took %v", c.name, d)
		}
	}
}

// TestYubiKeyCredProtect runs a registration captured from Chrome with a
// YubiKey 5Ci (testdata/teleport-31187.json; testdata/README.md gives its
// source and licence). Its authenticator data sets the extensions flag and
// writes {"credProtect": 2} after the COSE key, so the decoder's byte count
// must end the key exactly where the extensions begin.
func TestYubiKeyCredProtect(t *testing.T) {
	b, err := os.ReadFile("testdata/teleport-31187.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		RPID   string `json:"rpId"`
		Origin string `json:"origin"`
		Body   string `json:"body"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	var body struct {
		RawID    string `json:"rawId"`
		Response struct {
			ClientDataJSON    string `json:"clientDataJSON"`
			AttestationObject string `json:"attestationObject"`
		} `json:"response"`
	}
	if err := json.Unmarshal([]byte(f.Body), &body); err != nil {
		t.Fatal(err)
	}
	dec := base64.RawURLEncoding.DecodeString
	id, err1 := dec(body.RawID)
	cd, err2 := dec(body.Response.ClientDataJSON)
	aoRaw, err3 := dec(body.Response.AttestationObject)
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	var ao struct {
		AuthData []byte `cbor:"authData"`
	}
	if err := cbor.Unmarshal(aoRaw, &ao); err != nil {
		t.Fatal(err)
	}
	var cdm struct{ Challenge string }
	if err := json.Unmarshal(cd, &cdm); err != nil {
		t.Fatal(err)
	}
	ch, err := dec(cdm.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	ad := ao.AuthData
	keyAt := 55 + int(binary.BigEndian.Uint16(ad[53:55]))
	var k map[int64]any
	tail, err := cbor.UnmarshalFirst(ad[keyAt:], &k)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := k[-2].([]byte)
	y, _ := k[-3].([]byte)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if ad[32] != 0xc5 || !bytes.Equal(tail, cborOf(t, map[string]any{"credProtect": 2})) {
		t.Fatalf("the capture is not as recorded: flags %#x, extensions %x", ad[32], tail)
	}
	keyEnd := len(ad) - len(tail)
	yrp := passkey.RelyingParty{ID: f.RPID, Origin: f.Origin}
	for _, c := range []struct {
		name  string
		flags byte
		ad    []byte
		ok    bool
	}{
		{"as captured", 0xc5, ad, true},
		{"extensions removed, flag clear", 0x45, ad[:keyEnd], true},
		{"extensions removed, flag kept", 0xc5, ad[:keyEnd], false},
		{"extensions kept, flag clear", 0x45, ad, false},
		{"a byte after the extensions", 0xc5, append(bytes.Clone(ad), 0x00), false},
		{"the extensions twice", 0xc5, append(bytes.Clone(ad), tail...), false},
		{"the extensions cut short", 0xc5, ad[:len(ad)-1], false},
	} {
		r := passkey.Registration{CredentialID: id, ClientDataJSON: cd, AuthenticatorData: bytes.Clone(c.ad),
			PublicKey: spki, PublicKeyAlg: passkey.AlgES256}
		r.AuthenticatorData[32] = c.flags
		_, err := yrp.VerifyRegistration(r, ch)
		if c.ok && err != nil {
			t.Errorf("%s: %v, want accepted", c.name, err)
		}
		if !c.ok && !errors.Is(err, passkey.ErrAuthData) {
			t.Errorf("%s: %v, want ErrAuthData", c.name, err)
		}
	}
}
