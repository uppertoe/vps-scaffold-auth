package email

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
)

func TestNewBackendSelection(t *testing.T) {
	if s, err := New(Config{Backend: "log"}); err != nil || s == nil {
		t.Errorf("log backend: %v", err)
	} else if _, ok := s.(*LogSender); !ok {
		t.Errorf("log backend wrong type %T", s)
	}

	if s, err := New(Config{Backend: "smtp", SMTPHost: "h", From: "a@b"}); err != nil {
		t.Errorf("smtp backend: %v", err)
	} else if _, ok := s.(*SMTPSender); !ok {
		t.Errorf("smtp backend wrong type %T", s)
	}

	if s, err := New(Config{Backend: "resend", ResendAPIKey: "k", From: "a@b"}); err != nil {
		t.Errorf("resend backend: %v", err)
	} else if _, ok := s.(*ResendSender); !ok {
		t.Errorf("resend backend wrong type %T", s)
	}

	if _, err := New(Config{Backend: "smoke-signal"}); err == nil {
		t.Error("expected error for unknown backend")
	}
}

func TestLogSenderSucceeds(t *testing.T) {
	s := &LogSender{}
	if err := s.Send(context.Background(), Message{To: "a@b", Subject: "s", Text: "code 123456"}); err != nil {
		t.Errorf("LogSender.Send: %v", err)
	}
}

func TestBuildMIMEStripsHeaderInjection(t *testing.T) {
	// A label-derived Subject carrying CRLF must not break out into new headers
	// or a forged body.
	msg := Message{
		To:      "admin@example.com",
		Subject: "Break-glass used: Lab\r\nBcc: attacker@evil.com\r\n\r\nInjected body",
		Text:    "legit body",
	}
	out := string(buildMIME("auth@example.com", msg))
	headers, _, _ := strings.Cut(out, "\r\n\r\n")
	if strings.Contains(headers, "attacker@evil.com") {
		// Acceptable only if it stayed folded inside the Subject line, not as a
		// standalone Bcc header.
		for _, line := range strings.Split(headers, "\r\n") {
			if strings.HasPrefix(strings.ToLower(line), "bcc:") {
				t.Fatalf("injected Bcc header survived: %q", line)
			}
		}
	}
	if strings.Count(out, "\r\nSubject:") != 1 {
		t.Errorf("expected exactly one Subject header, MIME was:\n%s", out)
	}
}

func TestBuildMIMEResistsBoundaryInjection(t *testing.T) {
	// An attacker-controlled body field (e.g. the scanner User-Agent carried into
	// a break-glass notification) embeds what used to be the fixed boundary, to
	// forge an extra MIME part. With a random per-message boundary the embedded
	// delimiter is inert, so the message still parses to exactly two parts.
	inject := "Mozilla\r\n--vps-scaffold-auth-boundary\r\n" +
		"Content-Type: text/html\r\n\r\n<b>phish</b>\r\n--vps-scaffold-auth-boundary--"
	raw := buildMIME("auth@example.com", Message{
		To: "admin@example.com", Subject: "Break-glass used", Text: "ua: " + inject, HTML: "<p>hi</p>",
	})

	if strings.Contains(string(raw), `boundary="vps-scaffold-auth-boundary"`) {
		t.Fatal("message used the old fixed boundary; injection would succeed")
	}

	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse message: %v", err)
	}
	_, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		t.Fatalf("parse content-type: %v", err)
	}
	mr := multipart.NewReader(m.Body, params["boundary"])
	var bodies []string
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("read part: %v", err)
		}
		body, _ := io.ReadAll(p)
		bodies = append(bodies, string(body))
	}
	// The decisive check: the genuine HTML part must survive intact. With the old
	// fixed boundary the injected "--boundary--" close delimiter makes the parser
	// stop early, so the genuine "<p>hi</p>" part is never reached and the second
	// part is the attacker's forged "<b>phish</b>" instead — same part *count*,
	// which is why counting alone is insufficient. With a random boundary the
	// injected delimiters are inert body text and the real part is preserved.
	var sawGenuineHTML, sawForgedPart bool
	for _, b := range bodies {
		if strings.TrimSpace(b) == "<p>hi</p>" {
			sawGenuineHTML = true
		}
		if strings.TrimSpace(b) == "<b>phish</b>" {
			sawForgedPart = true // the injected content parsed as its own MIME part
		}
	}
	if !sawGenuineHTML {
		t.Fatalf("genuine HTML part did not survive; injection truncated the message. parts=%q", bodies)
	}
	if sawForgedPart {
		t.Fatalf("injected content parsed as a standalone MIME part. parts=%q", bodies)
	}
}

func TestRandomBoundaryIsPerMessage(t *testing.T) {
	a := string(buildMIME("auth@example.com", Message{To: "x@example.com", Subject: "s", Text: "t", HTML: "<p>t</p>"}))
	b := string(buildMIME("auth@example.com", Message{To: "x@example.com", Subject: "s", Text: "t", HTML: "<p>t</p>"}))
	if boundaryOf(a) == "" || boundaryOf(a) == boundaryOf(b) {
		t.Fatalf("boundary should be random per message: %q vs %q", boundaryOf(a), boundaryOf(b))
	}
}

// boundaryOf extracts the multipart boundary from a built message's headers.
func boundaryOf(mimeMsg string) string {
	const marker = `boundary="`
	i := strings.Index(mimeMsg, marker)
	if i < 0 {
		return ""
	}
	rest := mimeMsg[i+len(marker):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		return ""
	}
	return rest[:j]
}

func TestEnvelopeSender(t *testing.T) {
	cases := map[string]string{
		"Login <auth@example.com>":   "auth@example.com",
		"auth@example.com":           "auth@example.com",
		"  auth@example.com  ":       "auth@example.com",
		"auth@example.com (Sign-in)": "auth@example.com",
	}
	for in, want := range cases {
		if got, err := envelopeSender(in); err != nil || got != want {
			t.Errorf("envelopeSender(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if got, err := envelopeSender("not an address"); err == nil {
		t.Errorf("envelopeSender of no address = %q, want an error", got)
	}
}

// A relay that accepts the connection and then says nothing must not hold
// Send past its context: the dial, greeting and every later step are bounded.
func TestSMTPSendHonoursContextDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c) // accept and stall: never send the 220 greeting
			mu.Unlock()
		}
	}()
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	s := &SMTPSender{Host: host, Port: port, From: "a@b"}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = s.Send(ctx, Message{To: "x@y", Subject: "s", Text: "t"})
	if err == nil {
		t.Fatal("Send returned nil against a stalled relay")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Send took %v, want to return at the context deadline", elapsed)
	}
}

// A text-only message is sent as plain text, so a client that prefers HTML
// does not pick an empty alternative over the incident details.
func TestBuildMIMETextOnlyIsPlainText(t *testing.T) {
	raw := buildMIME("auth@example.com", Message{To: "oncall@example.com", Subject: "Break-glass used", Text: "Location: Lab 1"})
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	ct, _, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || ct != "text/plain" {
		t.Fatalf("Content-Type = %q (%v), want text/plain", m.Header.Get("Content-Type"), err)
	}
	body, _ := io.ReadAll(m.Body)
	if !strings.Contains(string(body), "Location: Lab 1") {
		t.Fatalf("body lacks the text: %q", body)
	}
}

// A body carrying a bare CR or a bare LF reaches the relay with every line
// ended by CRLF. net/smtp's DATA writer stuffs a dot only after an LF, so a
// bare CR followed by a dot would otherwise arrive unstuffed: "<CR>.<CR><LF>"
// is a sequence some servers take as the end of the message, which would let
// the rest of the body be read as SMTP commands (SMTP smuggling). Each body
// field and both message shapes are checked, as the DATA stream carries them.
func TestBuildMIMEEndsEveryLineWithCRLF(t *testing.T) {
	smuggle := "Lab\r.\r\nMAIL FROM:<ceo@example.org>\r\nRCPT TO:<victim@example.net>\r\nDATA\r\nforged\n.\r" +
		"\n.\nRSET\r\n"
	for name, msg := range map[string]Message{
		"text only":      {To: "a@example.com", Subject: "s", Text: smuggle},
		"text with html": {To: "a@example.com", Subject: "s", Text: smuggle, HTML: "<p>ok</p>"},
		"html":           {To: "a@example.com", Subject: "s", Text: "t", HTML: "<p>" + smuggle + "</p>"},
	} {
		raw := buildMIME("auth@example.com", msg)
		for i, c := range raw {
			if c == '\r' && (i+1 >= len(raw) || raw[i+1] != '\n') {
				t.Fatalf("%s: bare CR at byte %d: %q", name, i, raw)
			}
			if c == '\n' && (i == 0 || raw[i-1] != '\r') {
				t.Fatalf("%s: bare LF at byte %d: %q", name, i, raw)
			}
		}
		// On the wire, after the DATA writer's dot-stuffing, the only line
		// that is a lone dot is the terminator the writer adds.
		var wire bytes.Buffer
		w := textproto.NewWriter(bufio.NewWriter(&wire))
		dw := w.DotWriter()
		if _, err := dw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := dw.Close(); err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(wire.String(), "\r\n.\r\n"); n != 1 || !strings.HasSuffix(wire.String(), "\r\n.\r\n") {
			t.Fatalf("%s: the DATA stream ends the message %d times: %q", name, n, wire.String())
		}
		if strings.Contains(wire.String(), "\r.") {
			t.Fatalf("%s: a dot follows a bare CR on the wire: %q", name, wire.String())
		}
	}
}

// A sign-in code email carries the OTP-Token header, in the SMTP message and
// in the Resend payload; any other email, and a code or origin that could
// break out of the quoted strings, carries none.
func TestOTPTokenHeader(t *testing.T) {
	msg := Message{To: "a@example.com", Subject: "s", Text: "t", HTML: "<p>t</p>", OTPCode: "282397", OTPOrigin: "https://auth.example.com"}
	want := `"282397"; origin="https://auth.example.com"`
	if got := OTPTokenHeader(msg); got != want {
		t.Fatalf("header = %q, want %q", got, want)
	}
	raw := string(buildMIME("auth@example.com", msg))
	head, _, _ := strings.Cut(raw, "\r\n\r\n")
	if !strings.Contains(head, "\r\nOTP-Token: "+want+"\r\n") || strings.Count(raw, "OTP-Token:") != 1 {
		t.Fatalf("SMTP headers lack exactly one OTP-Token:\n%s", head)
	}
	for _, bad := range []Message{
		{OTPCode: "", OTPOrigin: "https://auth.example.com"},
		{OTPCode: "28239x", OTPOrigin: "https://auth.example.com"},
		{OTPCode: "282397", OTPOrigin: "https://auth.example.com\"; origin=\"https://evil.example"},
		{OTPCode: "282397", OTPOrigin: "https://auth.example.com\r\nBcc: x@evil.example"},
		{OTPCode: "282397", OTPOrigin: "javascript:alert(1)"},
	} {
		if got := OTPTokenHeader(bad); got != "" {
			t.Errorf("OTPTokenHeader(%+v) = %q, want none", bad, got)
		}
	}
	plain := string(buildMIME("auth@example.com", Message{To: "a@example.com", Subject: "s", Text: "t"}))
	if strings.Contains(plain, "OTP-Token") {
		t.Error("an email without a code carries OTP-Token")
	}

	var body []byte
	s := &ResendSender{APIKey: "k", From: "auth@example.com", Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		body, _ = io.ReadAll(r.Body)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"x"}`)), Header: http.Header{}}, nil
	})}}
	if err := s.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(body, &got); err != nil || got.Headers["OTP-Token"] != want {
		t.Fatalf("Resend payload headers = %v (%v)", got.Headers, err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The log backend writes the OTP-Token value after the text of a code email,
// and nothing for any other email.
func TestLogSenderOTPToken(t *testing.T) {
	buf := proclogtest.Capture(t)
	s := &LogSender{}
	_ = s.Send(context.Background(), Message{To: "a@example.com", Subject: "s", Text: "t", OTPCode: "282397", OTPOrigin: "https://auth.example.com"})
	_ = s.Send(context.Background(), Message{To: "b@example.com", Subject: "s", Text: "t"})
	out := buf.String()
	if recs := buf.Records(t); len(recs) != 2 || recs[0]["to"] != "a@example.com" || recs[0]["subject"] != "s" || recs[0]["text"] != "t" ||
		recs[0]["otp_token"] != `"282397"; origin="https://auth.example.com"` {
		t.Errorf("log lacks the OTP-Token value:\n%s", out)
	}
	if strings.Count(out, "otp_token") != 1 {
		t.Errorf("otp_token logged for an email without a code:\n%s", out)
	}
}
