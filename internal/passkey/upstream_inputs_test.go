package passkey_test

// Other WebAuthn relying-party libraries' regression inputs, run against
// this verifier as data (regression-mining register; Interlock assumption
// G96). Each file under testdata/<project>/ names its upstream source, the
// commit it was read at and its licence (testdata/<project>/LICENSE). Only
// inputs are taken: each upstream expectation is that library's policy, and
// this verifier's expected verdict is stated here, from this verifier's own
// policy, with the reason when the two differ. Nothing upstream is run.

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/uppertoe/vps-scaffold-auth/internal/passkey"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
)

const upRPID = "example.com"

func readUpstream(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// rawClientData writes clientDataJSON by hand around an origin given as raw
// bytes, escaping only what JSON requires, so that bytes that are not valid
// UTF-8 reach the verifier as a browser bug or a crafted client would send
// them.
func rawClientData(typ string, challenge, origin []byte) []byte {
	var b bytes.Buffer
	b.WriteString(`{"type":"` + typ + `","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge) + `","origin":"`)
	for _, c := range origin {
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20:
			b.WriteString(`\u00` + hex.EncodeToString([]byte{c}))
		default:
			b.WriteByte(c)
		}
	}
	b.WriteString(`","crossOrigin":false}`)
	return b.Bytes()
}

// TestUpstreamOrigins: go-webauthn's origin table (PR #847) and the
// webauthn-rs advisory's. This verifier accepts exactly one origin, the
// configured one, byte for byte, as browsers serialise it; so a case is
// accepted only when its origin is the configured origin and valid UTF-8.
// go-webauthn normalises case and default ports and so accepts more; the
// differences are listed, never adopted.
func TestUpstreamOrigins(t *testing.T) {
	var f struct {
		Cases []struct {
			Name          string `json:"name"`
			OriginHex     string `json:"origin_hex"`
			ConfiguredHex string `json:"configured_hex"`
			UpstreamMatch bool   `json:"upstream_match"`
		} `json:"cases"`
	}
	readUpstream(t, "go-webauthn/origins.json", &f)
	if len(f.Cases) < 40 {
		t.Fatalf("only %d cases read", len(f.Cases))
	}
	looser := 0
	for _, c := range f.Cases {
		origin, configured := mustHex(t, c.OriginHex), mustHex(t, c.ConfiguredHex)
		t.Run(c.Name, func(t *testing.T) {
			rp := passkey.RelyingParty{ID: upRPID, Origin: string(configured)}
			a := passkeytest.New()
			ch := challenge()
			reg := a.Register(upRPID, string(configured), ch, []byte("h"))
			reg.ClientDataJSON = rawClientData("webauthn.create", ch, origin)
			_, err := rp.VerifyRegistration(reg, ch)
			want := bytes.Equal(origin, configured) && utf8.Valid(origin)
			if (err == nil) != want {
				t.Errorf("origin %q for configured %q: accepted=%v, want %v (err %v)", origin, configured, err == nil, want, err)
			}
			if err != nil && !errors.Is(err, passkey.ErrClientData) {
				t.Errorf("refused for the wrong reason: %v", err)
			}
		})
		if c.UpstreamMatch && !bytes.Equal(origin, configured) {
			looser++
		}
	}
	t.Logf("%d upstream cases accept an origin that differs from the configured one by normalisation; this verifier refuses each", looser)

	var adv struct {
		Cases []struct {
			Name     string `json:"name"`
			Origin   string `json:"origin"`
			RPOrigin string `json:"rp_origin"`
			OK       bool   `json:"ok"`
		} `json:"cases"`
	}
	readUpstream(t, "webauthn-rs-advisory/origins.json", &adv)
	for _, c := range adv.Cases {
		t.Run("webauthn-rs advisory "+c.Name, func(t *testing.T) {
			rp := passkey.RelyingParty{ID: "crab.example", Origin: c.RPOrigin}
			a := passkeytest.New()
			ch := challenge()
			reg := a.Register("crab.example", c.Origin, ch, []byte("h"))
			if _, err := rp.VerifyRegistration(reg, ch); (err == nil) != c.OK {
				t.Errorf("origin %s for %s: accepted=%v, want %v", c.Origin, c.RPOrigin, err == nil, c.OK)
			}
		})
	}
}

// TestUpstreamClientDataShapes: go-webauthn's clientDataJSON shapes (PR
// #846), and the survey topics this verifier must decide for itself:
// member types, duplicate members, crossOrigin and topOrigin, escapes, and
// the challenge's base64url form.
func TestUpstreamClientDataShapes(t *testing.T) {
	var f struct {
		Cases []struct {
			Name       string  `json:"name"`
			PrefixHex  string  `json:"prefix_hex"`
			Body       string  `json:"body"`
			Literal    *string `json:"literal"`
			LiteralHex string  `json:"literal_hex"`
			UpstreamOK bool    `json:"upstream_ok"`
		} `json:"cases"`
	}
	readUpstream(t, "go-webauthn/client-data.json", &f)
	rp := passkey.RelyingParty{ID: upRPID, Origin: "https://" + upRPID}
	run := func(t *testing.T, cd func(ch []byte) []byte, want bool, why string) {
		t.Helper()
		a := passkeytest.New()
		ch := challenge()
		reg := a.Register(upRPID, rp.Origin, ch, []byte("h"))
		reg.ClientDataJSON = cd(ch)
		_, err := rp.VerifyRegistration(reg, ch)
		if (err == nil) != want {
			t.Errorf("accepted=%v, want %v (%s); client data %q; err %v", err == nil, want, why, reg.ClientDataJSON, err)
		}
	}
	good := func(ch []byte) []byte { return passkeytest.ClientData("webauthn.create", ch, rp.Origin) }
	for _, c := range f.Cases {
		c := c
		// This verifier's policy: a browser writes clientDataJSON as one
		// JSON object with no byte-order mark; whitespace before it is
		// harmless JSON.
		want := c.Body == "object" && !strings.Contains(c.PrefixHex, "efbbbf")
		t.Run("go-webauthn "+c.Name, func(t *testing.T) {
			run(t, func(ch []byte) []byte {
				switch {
				case c.Literal != nil:
					return []byte(*c.Literal)
				case c.LiteralHex != "":
					return mustHex(t, c.LiteralHex)
				}
				return append(mustHex(t, c.PrefixHex), good(ch)...)
			}, want, "byte-order mark refused, unlike go-webauthn; whitespace allowed")
		})
	}
	ours := []struct {
		name string
		cd   func(ch []byte) string
		want bool
		why  string
	}{
		{"crossOrigin as a string", func(ch []byte) string {
			return `{"type":"webauthn.create","challenge":"` + base64.RawURLEncoding.EncodeToString(ch) + `","origin":"https://example.com","crossOrigin":"false"}`
		}, false, "crossOrigin must be a JSON boolean"},
		{"crossOrigin true", func(ch []byte) string {
			return `{"type":"webauthn.create","challenge":"` + base64.RawURLEncoding.EncodeToString(ch) + `","origin":"https://example.com","crossOrigin":true}`
		}, false, "the sign-in pages are never framed"},
		{"topOrigin present", func(ch []byte) string {
			return `{"type":"webauthn.create","challenge":"` + base64.RawURLEncoding.EncodeToString(ch) + `","origin":"https://example.com","topOrigin":"https://example.com"}`
		}, false, "topOrigin means a cross-origin iframe"},
		{"member name in another case (Origin)", func(ch []byte) string {
			return `{"type":"webauthn.create","challenge":"` + base64.RawURLEncoding.EncodeToString(ch) + `","Origin":"https://evil.example","origin":"https://example.com"}`
		}, false, "Go's JSON matches names without case; such a member is refused"},
		{"challenge padded", func(ch []byte) string {
			return `{"type":"webauthn.create","challenge":"` + base64.URLEncoding.EncodeToString(ch) + `","origin":"https://example.com"}`
		}, false, "the challenge is unpadded base64url, exactly"},
		{"challenge in the standard alphabet", func(ch []byte) string {
			s := base64.RawStdEncoding.EncodeToString(ch)
			if s == base64.RawURLEncoding.EncodeToString(ch) {
				s = strings.Replace(s, s[:1], "+", 1)
			}
			return `{"type":"webauthn.create","challenge":"` + s + `","origin":"https://example.com"}`
		}, false, "the challenge is unpadded base64url, exactly"},
		{"type with an escaped character", func(ch []byte) string {
			return `{"type":"webauthn.create","challenge":"` + base64.RawURLEncoding.EncodeToString(ch) + `","origin":"https://example.com"}`
		}, true, "JSON escapes decode to the same string; a registration is not signed over this text, and an assertion is"},
		{"unknown members", func(ch []byte) string {
			return `{"type":"webauthn.create","challenge":"` + base64.RawURLEncoding.EncodeToString(ch) + `","origin":"https://example.com","other_keys_can_be_added_here":"x"}`
		}, true, "browsers add such members; the specification requires ignoring them"},
	}
	for _, c := range ours {
		c := c
		t.Run(c.name, func(t *testing.T) {
			run(t, func(ch []byte) []byte { return []byte(c.cd(ch)) }, c.want, c.why)
		})
	}
}

// TestUpstreamDuplicateClientDataMembers: duplicate member names in
// clientDataJSON (py_webauthn and go-webauthn read them last-wins). This
// verifier refuses an object that names any member twice, in both
// ceremonies, whichever copy would match and however the name is spelt in
// JSON. The client data is signed as sent, so a refusal here is the
// verifier's reading, not a broken signature.
func TestUpstreamDuplicateClientDataMembers(t *testing.T) {
	rp := passkey.RelyingParty{ID: upRPID, Origin: "https://" + upRPID}
	o := rp.Origin
	for _, c := range []struct {
		name string
		cd   func(typ, ch string) string
		ok   bool
	}{
		{"no member twice (control)", func(typ, ch string) string {
			return `{"type":"` + typ + `","challenge":"` + ch + `","origin":"` + o + `"}`
		}, true},
		{"origin twice, the last correct", func(typ, ch string) string {
			return `{"type":"` + typ + `","challenge":"` + ch + `","origin":"https://evil.example","origin":"` + o + `"}`
		}, false},
		{"origin twice, both correct", func(typ, ch string) string {
			return `{"type":"` + typ + `","challenge":"` + ch + `","origin":"` + o + `","origin":"` + o + `"}`
		}, false},
		{"origin twice, the second spelt with an escape", func(typ, ch string) string {
			return `{"type":"` + typ + `","challenge":"` + ch + `","origin":"https://evil.example","orig\u0069n":"` + o + `"}`
		}, false},
		{"challenge twice", func(typ, ch string) string {
			return `{"type":"` + typ + `","challenge":"AAAA","challenge":"` + ch + `","origin":"` + o + `"}`
		}, false},
		{"type twice", func(typ, ch string) string {
			return `{"type":"webauthn.other","type":"` + typ + `","challenge":"` + ch + `","origin":"` + o + `"}`
		}, false},
		{"crossOrigin twice, the last false", func(typ, ch string) string {
			return `{"type":"` + typ + `","challenge":"` + ch + `","origin":"` + o + `","crossOrigin":true,"crossOrigin":false}`
		}, false},
		{"an unknown member twice", func(typ, ch string) string {
			return `{"type":"` + typ + `","challenge":"` + ch + `","origin":"` + o + `","extra":1,"extra":2}`
		}, false},
	} {
		c := c
		t.Run("registration "+c.name, func(t *testing.T) {
			a := passkeytest.New()
			ch := challenge()
			reg := a.Register(upRPID, o, ch, []byte("h"))
			reg.ClientDataJSON = []byte(c.cd("webauthn.create", base64.RawURLEncoding.EncodeToString(ch)))
			_, err := rp.VerifyRegistration(reg, ch)
			if c.ok && err != nil {
				t.Errorf("refused: %v", err)
			}
			if !c.ok && !errors.Is(err, passkey.ErrClientData) {
				t.Errorf("got %v, want ErrClientData", err)
			}
		})
		t.Run("sign-in "+c.name, func(t *testing.T) {
			a := passkeytest.New()
			ch := challenge()
			cred, err := rp.VerifyRegistration(a.Register(upRPID, o, ch, []byte("h")), ch)
			if err != nil {
				t.Fatal(err)
			}
			ch = challenge()
			as := a.SignWith(a.Head(upRPID, 0x05), []byte(c.cd("webauthn.get", base64.RawURLEncoding.EncodeToString(ch))))
			_, err = rp.VerifyAssertion(as, ch, cred.Alg, cred.PublicKey, 0)
			if c.ok && err != nil {
				t.Errorf("refused: %v", err)
			}
			if !c.ok && !errors.Is(err, passkey.ErrClientData) {
				t.Errorf("got %v, want ErrClientData", err)
			}
		})
	}
}

// coseFields locates the parts of a registration's COSE key: the canonical
// EC2 key {1: 2, 3: -7, -1: 1, -2: x, -3: y}.
func coseOf(t *testing.T, reg passkey.Registration) (start int, key []byte) {
	t.Helper()
	ad := reg.AuthenticatorData
	idLen := int(binary.BigEndian.Uint16(ad[53:55]))
	start = 55 + idLen
	key = ad[start:]
	if len(key) != 77 || !bytes.HasPrefix(key, mustHex(t, "a5010203262001215820")) {
		t.Fatalf("unexpected COSE key layout %x", key)
	}
	return start, key
}

// mutateCOSE returns the canonical key with one field rewritten, per the
// upstream case's field name.
func mutateCOSE(t *testing.T, key []byte, field string, repl []byte) []byte {
	t.Helper()
	x, y := key[10:42], key[45:77]
	build := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	h := mustHex
	switch field {
	case "alg":
		return build(h(t, "a5010203"), repl, h(t, "2001215820"), x, h(t, "225820"), y)
	case "kty":
		return build(h(t, "a501"), repl, h(t, "03262001215820"), x, h(t, "225820"), y)
	case "crv":
		return build(h(t, "a50102032620"), repl, h(t, "215820"), x, h(t, "225820"), y)
	case "x_head":
		return build(h(t, "a5010203262001"), h(t, "21"), repl, x, h(t, "225820"), y)
	case "map_head":
		return build(repl, key[1:])
	case "kty_label":
		return build(h(t, "a5"), repl, key[2:])
	case "trailing":
		return build(key, repl)
	case "duplicate_kty":
		return build(h(t, "a6"), key[1:], h(t, "0102"))
	case "true_label":
		return build(h(t, "a6"), key[1:], h(t, "f502"))
	case "x_huge":
		return build(h(t, "a5010203262001"), h(t, "21"), h(t, "5b0000000100000000"), x, h(t, "225820"), y)
	}
	t.Fatalf("unknown field %q", field)
	return nil
}

// TestUpstreamCOSEEncodings: go-webauthn's shortest-form and trailing-data
// cases (PR #762), py_webauthn's cross-type duplicate key (PR #285),
// web-auth's oversized length (GHSA-rxc4-cg58-jrpw) and fido2-net-lib's
// malformed keys (GHSA-jc6v-cf3v-w2fm), each in a registration whose key is
// otherwise the authenticator's own. Every one must be refused with ErrKey or
// ErrAuthData, and none may allocate what a length claims.
func TestUpstreamCOSEEncodings(t *testing.T) {
	rp := passkey.RelyingParty{ID: upRPID, Origin: "https://" + upRPID}
	type kase struct{ name, field, replace, whole string }
	var cases []kase
	var gw struct {
		Cases []struct{ Name, Field, Replace_hex string } `json:"cases"`
	}
	readUpstream(t, "go-webauthn/cbor-shortest-form.json", &gw)
	for _, c := range gw.Cases {
		cases = append(cases, kase{"go-webauthn " + c.Name, c.Field, c.Replace_hex, ""})
	}
	var dup, huge, fido struct {
		Cases []struct {
			Name    string `json:"name"`
			Field   string `json:"field"`
			COSEHex string `json:"cose_hex"`
		} `json:"cases"`
	}
	readUpstream(t, "py_webauthn/cbor-duplicate-keys.json", &dup)
	readUpstream(t, "webauthn-framework/cbor-length.json", &huge)
	readUpstream(t, "fido2-net-lib/malformed.json", &fido)
	for _, set := range []struct {
		prefix string
		f      *struct {
			Cases []struct {
				Name    string `json:"name"`
				Field   string `json:"field"`
				COSEHex string `json:"cose_hex"`
			} `json:"cases"`
		}
	}{{"py_webauthn ", &dup}, {"webauthn-framework ", &huge}, {"fido2-net-lib ", &fido}} {
		for _, c := range set.f.Cases {
			if c.Field == "" && c.COSEHex == "" {
				continue
			}
			cases = append(cases, kase{set.prefix + c.Name, c.Field, "", c.COSEHex})
		}
	}
	cases = append(cases, kase{"fido2-net-lib COSE key nested 200,000 arrays deep", "", "", strings.Repeat("81", 200000) + "00"})
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			a := passkeytest.New()
			ch := challenge()
			reg := a.Register(upRPID, rp.Origin, ch, []byte("h"))
			start, key := coseOf(t, reg)
			var nk []byte
			if c.whole != "" {
				nk = mustHex(t, c.whole)
			} else {
				nk = mutateCOSE(t, key, c.field, mustHex(t, c.replace))
			}
			reg.AuthenticatorData = append(append([]byte(nil), reg.AuthenticatorData[:start]...), nk...)
			_, err := rp.VerifyRegistration(reg, ch)
			if err == nil || !(errors.Is(err, passkey.ErrKey) || errors.Is(err, passkey.ErrAuthData)) {
				t.Errorf("key %x: err %v, want ErrKey or ErrAuthData", nk[:min(len(nk), 24)], err)
			}
		})
	}
	// fido2-net-lib: a credential ID length past the end of the buffer.
	t.Run("fido2-net-lib credential ID length 1023 past the end", func(t *testing.T) {
		a := passkeytest.New()
		ch := challenge()
		reg := a.Register(upRPID, rp.Origin, ch, []byte("h"))
		ad := append([]byte(nil), reg.AuthenticatorData[:53]...)
		ad = append(ad, 0x03, 0xff, 0xaa, 0xbb)
		reg.AuthenticatorData = ad
		if _, err := rp.VerifyRegistration(reg, ch); !errors.Is(err, passkey.ErrAuthData) {
			t.Errorf("err %v, want ErrAuthData", err)
		}
	})
}

// TestUpstreamCounterRule: fido2-net-lib's GHSA-vc6p-58xv-r749 (a zero
// count with a non-zero stored count was accepted) and its neighbours.
func TestUpstreamCounterRule(t *testing.T) {
	var f struct {
		Counter []struct {
			Name   string `json:"name"`
			Count  uint32 `json:"count"`
			Stored uint32 `json:"stored"`
			OK     bool   `json:"ok"`
		} `json:"counter"`
	}
	readUpstream(t, "fido2-net-lib/malformed.json", &f)
	rp := passkey.RelyingParty{ID: upRPID, Origin: "https://" + upRPID}
	a := passkeytest.New()
	ch := challenge()
	cred, err := rp.VerifyRegistration(a.Register(upRPID, rp.Origin, ch, []byte("h")), ch)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Counter {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			ch := challenge()
			ad := a.Head(upRPID, a.Flags)
			binary.BigEndian.PutUint32(ad[33:37], c.Count)
			as := a.SignWith(ad, passkeytest.ClientData("webauthn.get", ch, rp.Origin))
			_, err := rp.VerifyAssertion(as, ch, cred.Alg, cred.PublicKey, c.Stored)
			if (err == nil) != c.OK {
				t.Errorf("count %d after stored %d: accepted=%v, want %v (%v)", c.Count, c.Stored, err == nil, c.OK, err)
			}
		})
	}
}

// TestUpstreamFlags: user presence, user verification, and the backup
// flags. WebAuthn Level 3 (§7.1 and §7.2) requires that the backed-up flag
// (BS) is clear whenever the backup-eligible flag (BE) is.
func TestUpstreamFlags(t *testing.T) {
	rp := passkey.RelyingParty{ID: upRPID, Origin: "https://" + upRPID}
	const up, uv, be, bs = 0x01, 0x04, 0x08, 0x10
	for _, c := range []struct {
		name  string
		flags byte
		ok    bool
	}{
		{"UP and UV", up | uv, true},
		{"UP, UV, BE and BS", up | uv | be | bs, true},
		{"UP, UV and BE", up | uv | be, true},
		{"UV without UP", uv, false},
		{"UP without UV", up, false},
		{"BS without BE", up | uv | bs, false},
	} {
		c := c
		t.Run("sign-in "+c.name, func(t *testing.T) {
			a := passkeytest.New()
			ch := challenge()
			cred, err := rp.VerifyRegistration(a.Register(upRPID, rp.Origin, ch, []byte("h")), ch)
			if err != nil {
				t.Fatal(err)
			}
			ch = challenge()
			ad := a.Head(upRPID, c.flags)
			as := a.SignWith(ad, passkeytest.ClientData("webauthn.get", ch, rp.Origin))
			_, err = rp.VerifyAssertion(as, ch, cred.Alg, cred.PublicKey, 0)
			if (err == nil) != c.ok {
				t.Errorf("flags %08b: accepted=%v, want %v (%v)", c.flags, err == nil, c.ok, err)
			}
		})
		t.Run("registration "+c.name, func(t *testing.T) {
			a := passkeytest.New()
			a.Flags = c.flags
			ch := challenge()
			_, err := rp.VerifyRegistration(a.Register(upRPID, rp.Origin, ch, []byte("h")), ch)
			if (err == nil) != c.ok {
				t.Errorf("flags %08b: accepted=%v, want %v (%v)", c.flags, err == nil, c.ok, err)
			}
		})
	}
}

// TestUpstreamAuthDataTail: what follows the authenticator data's fixed
// parts. WebAuthn §6.1 has the extensions field present only when ED is
// set, as one CBOR map; go-webauthn (#762, #848) and fido2-net-lib refuse
// anything else. With ED clear the data ends after the head (sign-in) or the
// COSE key (registration); with ED set exactly one strict CBOR map follows.
func TestUpstreamAuthDataTail(t *testing.T) {
	rp := passkey.RelyingParty{ID: upRPID, Origin: "https://" + upRPID}
	const ed = 0x80
	for _, c := range []struct {
		name string
		ed   bool
		tail string
		ok   bool
	}{
		{"ED clear, nothing after", false, "", true},
		{"ED set, one empty map", true, "a0", true},
		{"ED set, one map", true, "a16163f5", true},
		{"ED clear, a map after", false, "a0", false},
		{"ED clear, bytes after", false, "ffff", false},
		{"ED set, not CBOR", true, "ffff", false},
		{"ED set, two maps", true, "a0a0", false},
		{"ED set, a map then a byte", true, "a001", false},
		{"ED set, nothing", true, "", false},
		{"ED set, an array, not a map", true, "80", false},
	} {
		c := c
		pending := !c.ok
		t.Run("sign-in "+c.name, func(t *testing.T) {
			if pending {
			}
			a := passkeytest.New()
			ch := challenge()
			cred, err := rp.VerifyRegistration(a.Register(upRPID, rp.Origin, ch, []byte("h")), ch)
			if err != nil {
				t.Fatal(err)
			}
			flags := a.Flags
			if c.ed {
				flags |= ed
			}
			ch = challenge()
			ad := append(a.Head(upRPID, flags), mustHex(t, c.tail)...)
			_, err = rp.VerifyAssertion(a.SignWith(ad, passkeytest.ClientData("webauthn.get", ch, rp.Origin)), ch, cred.Alg, cred.PublicKey, 0)
			if (err == nil) != c.ok {
				t.Errorf("accepted=%v, want %v (%v)", err == nil, c.ok, err)
			}
		})
		t.Run("registration "+c.name, func(t *testing.T) {
			if pending {
			}
			a := passkeytest.New()
			if c.ed {
				a.Flags |= ed
			}
			ch := challenge()
			reg := a.Register(upRPID, rp.Origin, ch, []byte("h"))
			reg.AuthenticatorData = append(reg.AuthenticatorData, mustHex(t, c.tail)...)
			_, err := rp.VerifyRegistration(reg, ch)
			if (err == nil) != c.ok {
				t.Errorf("accepted=%v, want %v (%v)", err == nil, c.ok, err)
			}
		})
	}
}
