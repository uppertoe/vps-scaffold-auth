package email

import (
	"bytes"
	"net/mail"
	"strings"
	"testing"
)

// fromOf builds a message from the given From and returns the From header as
// a reader parses it, after checking that every header line is within 78
// characters and, when the address itself is ASCII, holds only ASCII. An
// address outside ASCII cannot be encoded in a header, so it is sent as it
// stands.
func fromOf(t *testing.T, from string) *mail.Address {
	t.Helper()
	raw, err := BuildMIME(from, Message{To: "amy@example.org", Subject: "s", Text: "x"})
	if err != nil {
		t.Fatalf("BuildMIME(%q): %v", from, err)
	}
	head, _, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	for _, line := range strings.Split(string(head), "\r\n") {
		// A line holding one token too long to fold, such as a long bare
		// address, may pass 78 characters, but never RFC 5322's 998.
		_, value, found := strings.Cut(line, ":")
		if !found {
			value = line
		}
		if len(line) > 998 || len(line) > 78 && strings.Contains(strings.TrimSpace(value), " ") {
			t.Errorf("header line is %d characters: %q", len(line), line)
		}
		for i := 0; i < len(line) && asciiAddress(from); i++ {
			if line[i] < ' ' || line[i] > '~' {
				t.Fatalf("header line holds a byte outside printable ASCII: %q", line)
			}
		}
	}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	a, err := mail.ParseAddress(m.Header.Get("From"))
	if err != nil {
		t.Fatalf("the From header %q does not parse: %v", m.Header.Get("From"), err)
	}
	return a
}

// A display name outside ASCII is sent as RFC 2047 encoded words, so a relay
// without SMTPUTF8 sees only ASCII, and a reader shows the name as written.
func TestFromDisplayNameIsEncoded(t *testing.T) {
	for _, c := range []struct{ from, name string }{
		{"Zo\u00EB Example <auth@example.org>", "Zo\u00EB Example"},
		{"\"S\u00E9curit\u00E9: connexion\" <auth@example.org>", "S\u00E9curit\u00E9: connexion"},
		{"\u65E5\u672C\u8A9E <auth@example.org>", "\u65E5\u672C\u8A9E"},
		{strings.Repeat("\u00E9", 60) + " <auth@example.org>", strings.Repeat("\u00E9", 60)},
		{"Sign-in <auth@example.org>", "Sign-in"},
		{"\"Sign-in: Example\" <auth@example.org>", "Sign-in: Example"},
		{"auth@example.org", ""},
	} {
		a := fromOf(t, c.from)
		if a.Name != c.name || a.Address != "auth@example.org" {
			t.Errorf("From %q reads as %q <%s>, want %q <auth@example.org>", c.from, a.Name, a.Address, c.name)
		}
	}
}

// Whatever EMAIL_FROM NormalizeFrom accepts parses back to the same name and
// address, and the From header the gateway writes reads as that name and
// address too.
func FuzzNormalizeFrom(f *testing.F) {
	for _, s := range []string{
		"auth@example.org", "Sign-in <auth@example.org>", "Sign-in: Example <auth@example.org>",
		"Backbar @ Example <auth@example.org>", "Sign-in\tExample <auth@example.org>",
		`Say "hi": now <auth@example.org>`, `Back\slash: x <auth@example.org>`,
		"Zo\u00EB: x <auth@example.org>", "=?UTF-8?q?a?= <auth@example.org>", "a  b: c <auth@example.org>",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, err := NormalizeFrom(in)
		if err != nil {
			return
		}
		got, err := mail.ParseAddress(out)
		if err != nil {
			t.Fatalf("NormalizeFrom(%q) = %q, which does not parse: %v", in, out, err)
		}
		if want, err := mail.ParseAddress(in); err == nil {
			if want.Name = strings.ReplaceAll(want.Name, "\t", " "); got.Name != want.Name || got.Address != want.Address {
				t.Fatalf("NormalizeFrom(%q) = %q, which reads as %q <%s>, want %q <%s>", in, out, got.Name, got.Address, want.Name, want.Address)
			}
		} else {
			v := strings.ReplaceAll(in, "\t", " ")
			i := strings.LastIndex(v, "<")
			name, addr := strings.Join(strings.FieldsFunc(v[:i], func(r rune) bool { return r == ' ' }), " "), v[i+1:len(v)-1]
			if got.Name != name || got.Address != addr {
				t.Fatalf("NormalizeFrom(%q) = %q, which reads as %q <%s>, want %q <%s>", in, out, got.Name, got.Address, name, addr)
			}
		}
		if sent := fromOf(t, out); sent.Name != got.Name || sent.Address != got.Address {
			t.Fatalf("From %q is sent as %q <%s>, want %q <%s>", out, sent.Name, sent.Address, got.Name, got.Address)
		}
		if env, _ := envelopeSender(out); env != got.Address {
			t.Fatalf("From %q gives MAIL FROM %q, but the header names %q", out, env, got.Address)
		}
	})
}

// asciiAddress reports whether the address part of from is ASCII.
func asciiAddress(from string) bool {
	a, err := mail.ParseAddress(from)
	if err != nil {
		return false
	}
	for i := 0; i < len(a.Address); i++ {
		if a.Address[i] >= 0x80 {
			return false
		}
	}
	return true
}

// MAIL FROM and the From header name the same address, whatever form the
// From takes: a comment, a group or a quoted display name holding brackets
// does not make the envelope differ from the header.
func TestEnvelopeSenderIsTheHeaderAddress(t *testing.T) {
	for _, from := range []string{
		"auth@example.org (Sign-in)", "Sign-in <auth@example.org> (Example)", "Sign-in: auth@example.org;",
		"\"x <eve@example.org>\" <auth@example.org>", "Sign-in <auth@example.org>", "auth@example.org",
	} {
		if CheckFrom(from) != nil {
			continue
		}
		env, _ := envelopeSender(from)
		if sent := fromOf(t, from); env != sent.Address || env != "auth@example.org" {
			t.Errorf("From %q gives MAIL FROM %q and a header naming %q, want auth@example.org for both", from, env, sent.Address)
		}
	}
}
