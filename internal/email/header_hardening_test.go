package email

import (
	"bytes"
	"net/mail"
	"sort"
	"strings"
	"testing"
)

// No control character and no bidirectional override reaches a reader's
// Subject: not NUL, ESC or another C0 control, not DEL or a C1 control, and
// not U+202A to U+202E or U+2066 to U+2069, which can reorder what a reader
// shows, such as making a card's label read backwards. Invalid UTF-8 is sent
// as U+FFFD.
func TestSubjectCarriesNoControlOrBidiOverride(t *testing.T) {
	cases := map[string]struct{ in, want string }{
		"NUL":                    {"code\x00 1234", "code 1234"},
		"ESC":                    {"\x1b[31mred\x1b[0m", "[31mred[0m"},
		"tab":                    {"a\tb", "a b"},
		"DEL":                    {"a\x7fb", "ab"},
		"C1":                     {"a\u0085b\u009bc", "abc"},
		"right-to-left override": {"Card \u202Egnp.exe", "Card gnp.exe"},
		"isolates":               {"\u2066a\u2067b\u2068c\u2069", "abc"},
		"embeddings":             {"\u202Aa\u202Bb\u202Cc\u202Dd", "abcd"},
		"invalid UTF-8":          {"a\xffb", "a\uFFFDb"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			raw := buildMIME("auth@example.org", Message{To: "amy@example.org", Subject: c.in, Text: "x"})
			got, lines := subjectOf(t, raw)
			if got != c.want {
				t.Errorf("subject = %q, want %q", got, c.want)
			}
			checkHeaderLines(t, lines)
		})
	}
}

// The first line of a header is within 78 characters too: a Subject whose
// first word is long is folded before that word.
func TestFirstSubjectLineIsShort(t *testing.T) {
	for _, s := range []string{strings.Repeat("\u00E9", 40), strings.Repeat("b", 76), strings.Repeat("c", 70) + " d"} {
		raw := buildMIME("auth@example.org", Message{To: "amy@example.org", Subject: s, Text: "x"})
		got, lines := subjectOf(t, raw)
		if got != s {
			t.Errorf("subject = %q, want %q", got, s)
		}
		checkHeaderLines(t, lines)
	}
}

// Whatever the Subject holds, the message has exactly the gateway's headers:
// a Subject cannot add one.
func TestSubjectAddsNoHeader(t *testing.T) {
	for _, s := range []string{"x\r\nBcc: eve@example.org", "x\nX-Evil: 1", "x\r\n\r\nbody", strings.Repeat("\u00E9 ", 300), "=?UTF-8?q?a?=\r\nBcc: eve@example.org"} {
		raw := buildMIME("auth@example.org", Message{To: "amy@example.org", Subject: s, Text: "x"})
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		var keys []string
		for k := range m.Header {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		want := "Content-Transfer-Encoding,Content-Type,From,Mime-Version,Subject,To"
		if got := strings.Join(keys, ","); got != want {
			t.Errorf("subject %q: headers %s, want %s", s, got, want)
		}
	}
}
