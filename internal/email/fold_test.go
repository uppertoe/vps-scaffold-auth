package email

import (
	"bytes"
	"mime"
	"net/mail"
	"strings"
	"testing"
	"unicode/utf8"
)

// subjectOf parses a built message as a mail reader would, unfolding the
// header and decoding its encoded words, and returns the Subject and the
// raw header lines.
func subjectOf(t *testing.T, raw []byte) (string, []string) {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse message: %v", err)
	}
	got, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil {
		t.Fatalf("decode subject: %v", err)
	}
	head, _, _ := strings.Cut(string(raw), "\r\n\r\n")
	return got, strings.Split(head, "\r\n")
}

// A subject arrives intact, whatever it holds, and no header line is long:
// every line is within 78 characters, except that the first line of a header
// may run to 998, which RFC 5322 makes the hard limit. A continuation line
// starts with a space and holds more than the space.
func TestSubjectFoldsAndSurvives(t *testing.T) {
	cases := map[string]string{
		"long and not ASCII":         strings.Repeat("Réanimation de l’équipe ", 20),
		"a long label, no spaces":    strings.Repeat("a", 2000),
		"looks like an encoded word": "Card =?UTF-8?q?Bonjour?= used",
		"an encoded word alone":      "=?UTF-8?B?SGVsbG8=?=",
		"runs of spaces":             "a" + strings.Repeat(" ", 200) + "b",
		"ordinary":                   "Your sign-in code",
		"empty":                      "",
	}
	for name, subject := range cases {
		t.Run(name, func(t *testing.T) {
			raw := buildMIME("Gateway <auth@example.org>", Message{To: "amy@example.org", Subject: subject, Text: "x"})
			got, lines := subjectOf(t, raw)
			if got != subject {
				t.Errorf("subject = %q, want %q", got, subject)
			}
			for i, l := range lines {
				if len(l) > 998 {
					t.Errorf("line %d is %d characters", i, len(l))
				}
				if strings.HasPrefix(l, " ") {
					if len(l) > 78 {
						t.Errorf("continuation line %d is %d characters: %q", i, len(l), l)
					}
					if strings.TrimSpace(l) == "" {
						t.Errorf("continuation line %d holds only white space", i)
					}
				}
			}
		})
	}
}

// An ordinary ASCII subject is sent as it is, neither encoded nor folded.
func TestOrdinarySubjectIsPlain(t *testing.T) {
	raw := string(buildMIME("auth@example.org", Message{To: "amy@example.org", Subject: "Your sign-in code", Text: "x"}))
	if !strings.Contains(raw, "\r\nSubject: Your sign-in code\r\n") {
		t.Errorf("an ordinary subject was changed:\n%s", raw)
	}
}

// Any subject, after sanitizeHeader's CR and LF rule, arrives as it was sent,
// within the line limits.
func FuzzSubject(f *testing.F) {
	for _, s := range []string{"", "Your sign-in code", "=?UTF-8?q?x?=", "Réanimation", strings.Repeat("a", 300), " a  b ", "\t", "é" + strings.Repeat(" ", 90)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, subject string) {
		if !utf8.ValidString(subject) {
			t.Skip()
		}
		want := sanitizeHeader(subject)
		raw := buildMIME("auth@example.org", Message{To: "amy@example.org", Subject: subject, Text: "x"})
		got, lines := subjectOf(t, raw)
		if got != want {
			t.Fatalf("subject = %q, want %q", got, want)
		}
		for i, l := range lines {
			if len(l) > 998 || strings.HasPrefix(l, " ") && (len(l) > 78 || strings.TrimSpace(l) == "") {
				t.Fatalf("line %d is %d characters: %q", i, len(l), l)
			}
		}
	})
}
