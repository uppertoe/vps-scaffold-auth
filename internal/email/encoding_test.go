package email

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
)

// decodedParts returns the decoded bodies of a multipart message, in order.
// multipart.Reader decodes a quoted-printable part itself.
func decodedParts(t *testing.T, raw []byte) []string {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse message: %v", err)
	}
	_, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("parse content-type: %v", err)
	}
	mr := multipart.NewReader(m.Body, params["boundary"])
	var out []string
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			return out
		} else if err != nil {
			t.Fatalf("read part: %v", err)
		}
		b, _ := io.ReadAll(p)
		out = append(out, string(b))
	}
}

func TestBuildMIMEKeepsLinesShortAndASCII(t *testing.T) {
	long := strings.Repeat("a", 3000)
	name := "Zoë Ngā Øyvind"
	raw := buildMIME("auth@example.com", Message{
		To: "a@example.com", Subject: "s",
		Text: name + "\n" + long,
		HTML: `<p class="x">` + name + `</p><a href="https://example.com/?a=1&b=2">` + long + `</a>`,
	})
	inBody := false
	for i, line := range strings.Split(string(raw), "\r\n") {
		if line == "" {
			inBody = true
		}
		// SMTP allows 998 characters; quoted-printable keeps a body line to 76.
		if len(line) > 998 || inBody && len(line) > 78 {
			t.Errorf("line %d has %d characters", i, len(line))
		}
		for _, c := range []byte(line) {
			if c >= 0x80 {
				t.Fatalf("line %d holds a byte that is not ASCII: %q", i, line)
			}
		}
	}
	bodies := decodedParts(t, raw)
	if len(bodies) != 2 {
		t.Fatalf("parts = %d, want 2", len(bodies))
	}
	if want := name + "\r\n" + long; strings.TrimRight(bodies[0], "\r\n") != want {
		t.Errorf("the text part did not decode to the original")
	}
	if !strings.Contains(bodies[1], `href="https://example.com/?a=1&b=2"`) || !strings.Contains(bodies[1], name) {
		t.Errorf("the HTML part did not decode to the original: %.120q", bodies[1])
	}
}

func TestBuildMIMEEncodesOnlyNonASCIISubjects(t *testing.T) {
	plain := string(buildMIME("auth@example.com", Message{To: "a@example.com", Subject: "Your sign-in code", Text: "t"}))
	if !strings.Contains(plain, "\r\nSubject: Your sign-in code\r\n") {
		t.Errorf("an ASCII subject was changed")
	}
	raw := buildMIME("auth@example.com", Message{To: "a@example.com", Subject: "Teams in Ngā Tāngata have changed", Text: "t"})
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	got, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil || got != "Teams in Ngā Tāngata have changed" {
		t.Errorf("subject decoded to %q, %v", got, err)
	}
	if strings.ContainsAny(m.Header.Get("Subject"), "āĀ") {
		t.Errorf("the subject was sent unencoded")
	}
}

func TestBuildMIMEPlainTextIsQuotedPrintable(t *testing.T) {
	raw := buildMIME("auth@example.com", Message{To: "a@example.com", Subject: "s", Text: "Ward 5 = Zoë"})
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if m.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
		t.Fatalf("Content-Transfer-Encoding = %q", m.Header.Get("Content-Transfer-Encoding"))
	}
	b, _ := io.ReadAll(quotedprintable.NewReader(m.Body))
	if strings.TrimRight(string(b), "\r\n") != "Ward 5 = Zoë" {
		t.Errorf("body decoded to %q", b)
	}
}
