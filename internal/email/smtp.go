package email

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
	"unicode/utf8"
)

// smtpDefaultTimeout bounds a send whose context carries no deadline. net/smtp
// has no timeouts of its own, so without this a stalled relay would hold the
// connection, its goroutine and its socket open indefinitely.
const smtpDefaultTimeout = 30 * time.Second

// SMTPSender delivers mail via an SMTP relay. TLS is MANDATORY: port 465 uses
// implicit TLS (SMTPS); every other port requires STARTTLS and the send is
// refused if the server does not advertise it. This closes the STARTTLS-strip
// downgrade where an active MITM removes the capability and net/smtp's
// best-effort SendMail would silently transmit the OTP (a live credential) in
// cleartext.
type SMTPSender struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
}

// Send delivers a single message over an authenticated, TLS-protected channel.
func (s *SMTPSender) Send(ctx context.Context, msg Message) error {
	body, err := BuildMIME(s.From, msg)
	if err != nil {
		return err
	}
	addr := fmt.Sprintf("%s:%d", s.Host, s.Port)
	tlsCfg := &tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12}

	// Every step of the exchange is bounded by the context: the dial honours
	// cancellation, the connection carries an absolute deadline, and a cancel
	// after the dial closes the socket so a blocked read or write returns.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(smtpDefaultTimeout)
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	dialer := &net.Dialer{Timeout: smtpDefaultTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp dial: %w", err)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return fmt.Errorf("smtp deadline: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	var client *smtp.Client
	if s.Port == 465 {
		// Implicit TLS: the whole connection is wrapped from the first byte.
		tconn := tls.Client(conn, tlsCfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return fmt.Errorf("smtp tls dial: %w", err)
		}
		client, err = smtp.NewClient(tconn, s.Host)
	} else {
		client, err = smtp.NewClient(conn, s.Host)
	}
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp dial: %w", err)
	}
	defer client.Close()

	if s.Port != 465 {
		// STARTTLS is required. A server (or a MITM stripping the capability)
		// that does not offer it means we would send in cleartext -- fail closed.
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("smtp: server does not advertise STARTTLS; refusing to send OTP in cleartext")
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}

	if s.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", s.Username, s.Password, s.Host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	sender, err := envelopeSender(s.From)
	if err != nil {
		return err
	}
	if err := client.Mail(sender); err != nil {
		return fmt.Errorf("smtp mail: %w", err)
	}
	if err := client.Rcpt(msg.To); err != nil {
		return fmt.Errorf("smtp rcpt: %w", err)
	}
	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := wc.Write(body); err != nil {
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("smtp data close: %w", err)
	}
	return client.Quit()
}

// BuildMIME is the message as SMTPSender writes it after DATA: headers,
// sanitised, and the text and HTML parts. Another transport, such as a
// demonstration build's capture transport, sends the same bytes. A From or To
// that is not exactly one clean address is refused, and nothing is built.
func BuildMIME(from string, msg Message) ([]byte, error) {
	if err := checkAddresses(from, msg.To); err != nil {
		return nil, err
	}
	return buildMIME(from, msg), nil
}

// buildMIME assembles a minimal multipart/alternative message with text and
// HTML parts. The boundary is random per message so a body that contains
// attacker-controlled text -- e.g. the scanner User-Agent carried into a
// break-glass notification -- cannot embed a matching delimiter to inject an
// extra MIME part. (Header injection is separately prevented by sanitizeHeader;
// the body parts are written verbatim, so the unguessable boundary is what keeps
// body content from breaking the MIME structure.)
//
// A message with no HTML part is sent as plain text, not as a multipart
// whose HTML alternative is empty: a client that prefers HTML would otherwise
// show an empty notice. The gateway's own emails all carry HTML; a
// break-glass notifier built without WithEmail sends text only.
//
// Each body is sent quoted-printable (qpBody), so no bare CR or bare LF
// reaches the DATA stream.
func buildMIME(from string, msg Message) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", fromHeader(sanitizeHeader(from)))
	fmt.Fprintf(&b, "To: %s\r\n", sanitizeHeader(msg.To))
	fmt.Fprintf(&b, "Subject: %s\r\n", encodeHeaderText(sanitizeHeader(msg.Subject)))
	if v := OTPTokenHeader(msg); v != "" {
		fmt.Fprintf(&b, "OTP-Token: %s\r\n", sanitizeHeader(v))
	}
	b.WriteString("MIME-Version: 1.0\r\n")
	if msg.HTML == "" {
		b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
		b.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
		b.WriteString(qpBody(msg.Text))
		b.WriteString("\r\n")
		return []byte(b.String())
	}
	boundary := randomBoundary()
	fmt.Fprintf(&b, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", boundary)

	fmt.Fprintf(&b, "--%s\r\n", boundary)
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	b.WriteString(qpBody(msg.Text))
	b.WriteString("\r\n\r\n")

	fmt.Fprintf(&b, "--%s\r\n", boundary)
	b.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	b.WriteString(qpBody(msg.HTML))
	b.WriteString("\r\n\r\n")

	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return []byte(b.String())
}

// qpBody encodes a body as quoted-printable. The encoding keeps every line
// within 76 characters, well under SMTP's limit of 998, and sends text that is
// not ASCII, such as a name with an accent, as 7-bit, so a relay that does
// not offer 8BITMIME neither rejects nor alters it.
//
// The encoding also closes SMTP smuggling. The encoder writes each LF, CRLF
// or bare CR in the body as a CRLF line break (TestQPBodyLineBreaks), so the
// DATA stream holds no bare CR or LF. net/smtp's DATA writer stuffs a dot only at the start of a
// line it has seen begin after an LF, so a bare CR would let "<CR>.<CR><LF>",
// which some servers take as the end of the message, reach the relay with its
// dot unstuffed. With every break a CRLF, a dot after one is always stuffed.
// A body cannot write a boundary line of its own either: the boundary is
// random, and the encoder escapes "=" as "=3D".
func qpBody(v string) string {
	var b strings.Builder
	w := quotedprintable.NewWriter(&b)
	// Writing to a strings.Builder cannot fail.
	_, _ = w.Write([]byte(v))
	_ = w.Close()
	return b.String()
}

// encodeHeaderText returns a header value, after "Name: ", ready to write:
// encoded where it must be and folded so that no line is long. CR and LF are
// removed first (sanitizeHeader), so only the fold below breaks a line.
//
// A value is sent as RFC 2047 encoded words, every byte of it, when it holds
// text that is not ASCII, when it holds "=?" (so that an ASCII label which
// looks like an encoded word reads as the text it is, not as what it would
// decode to), or when one of its words is too long to fold. Otherwise it is
// sent as it is. Either way the value is folded at its spaces, with CRLF and
// a space, so that each continuation line is within 78 characters and no
// line passes SMTP's 998 (TestSubjectFoldsAndSurvives).
func encodeHeaderText(v string) string {
	if needsEncodedWords(v) {
		return foldHeader(qWords(v))
	}
	return foldHeader(strings.Split(v, " "))
}

// maxPlainWord is the longest word sent unencoded: a continuation line of a
// space and the word is then within 78 characters.
const maxPlainWord = 76

// needsEncodedWords also encodes a run of spaces, which would otherwise be a
// long line with nowhere to fold it, and a space at either end, which a
// reader trims from a plain header; encoded, each space is "_".
func needsEncodedWords(v string) bool {
	if strings.Contains(v, "=?") || strings.Contains(v, "  ") || strings.HasPrefix(v, " ") || strings.HasSuffix(v, " ") {
		return true
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < ' ' || c > '~' {
			return true
		}
	}
	for _, w := range strings.Split(v, " ") {
		if len(w) > maxPlainWord {
			return true
		}
	}
	return false
}

// qWords encodes all of v as RFC 2047 Q-encoded words of at most 75
// characters each, never splitting a character's bytes between two words.
// A reader joins adjacent encoded words with no space between them, so the
// words together decode to exactly v, its spaces included.
func qWords(v string) []string {
	const prefix, suffix = "=?UTF-8?q?", "?="
	const room = 75 - len(prefix) - len(suffix)
	var words []string
	var cur strings.Builder
	for _, r := range v {
		var enc string
		switch {
		case r == ' ':
			enc = "_"
		case r < utf8.RuneSelf && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!*+-/", r)):
			enc = string(r)
		default:
			var buf [utf8.UTFMax]byte
			for _, c := range buf[:utf8.EncodeRune(buf[:], r)] {
				enc += fmt.Sprintf("=%02X", c)
			}
		}
		if cur.Len()+len(enc) > room {
			words = append(words, prefix+cur.String()+suffix)
			cur.Reset()
		}
		cur.WriteString(enc)
	}
	if cur.Len() > 0 || len(words) == 0 {
		words = append(words, prefix+cur.String()+suffix)
	}
	return words
}

// fromHeader is the From header's value, written again from the parsed name
// and address so that a reader sees exactly those, and folded as a Subject
// is. A display name with text outside printable ASCII, or that needs it for
// another reason, is sent as RFC 2047 encoded words, as a Subject is, so a
// relay without SMTPUTF8 neither refuses nor alters it (qWords writes only the
// characters RFC 2047 allows in a display name). An address outside ASCII
// cannot be encoded, so it is sent as it stands.
func fromHeader(from string) string {
	a, err := mail.ParseAddress(from)
	if err != nil {
		return from
	}
	// The parser returns a quoted local part unquoted; mail.Address quotes it
	// again.
	spec := (&mail.Address{Address: a.Address}).String()
	switch {
	case a.Name == "":
		return strings.TrimSuffix(strings.TrimPrefix(spec, "<"), ">")
	case needsEncodedWords(a.Name):
		return foldHeader(append(qWords(a.Name), spec))
	default:
		return foldHeader(strings.Split((&mail.Address{Name: a.Name, Address: a.Address}).String(), " "))
	}
}

// foldHeader joins words with spaces, breaking the line before a word with
// CRLF and a space where the line would pass 78 characters. An empty word,
// from a run of spaces, never starts a line, so no continuation line holds
// only white space. The first line is counted as if "Subject: " came first.
func foldHeader(words []string) string {
	var b strings.Builder
	n := len("Subject: ")
	for i, w := range words {
		switch {
		case i == 0 && n+len(w) > 78:
			// The first word does not fit after "Subject: ", so the
			// value starts on a continuation line.
			b.WriteString("\r\n ")
			n = 1
		case i == 0:
		case w != "" && n+1+len(w) > 78:
			b.WriteString("\r\n")
			n = 0
			fallthrough
		default:
			b.WriteByte(' ')
			n++
		}
		b.WriteString(w)
		n += len(w)
	}
	return b.String()
}

// sanitizeHeader strips CR and LF so a value carried into an email header
// (e.g. an admin-set break-glass label flowing into the Subject) cannot inject
// additional headers or a body. Newlines are replaced with a single space.
//
// It also replaces invalid UTF-8 with U+FFFD, turns a tab into a space, and
// drops every other control character (C0, DEL and C1) and the bidirectional
// embeddings, overrides and isolates (U+202A to U+202E, U+2066 to U+2069),
// which could make a reader show a label reordered, such as backwards
// (TestSubjectCarriesNoControlOrBidiOverride).
func sanitizeHeader(v string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f:
			return -1
		case r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069:
			return -1
		}
		return r
	}, strings.ToValidUTF8(v, string(utf8.RuneError)))
}

// randomBoundary returns an unguessable multipart boundary (hex, valid in the
// boundary charset). A random boundary is what makes body injection infeasible:
// an attacker can't embed a delimiter that matches a value they can't predict.
func randomBoundary() string {
	var raw [18]byte
	if _, err := rand.Read(raw[:]); err != nil {
		// crypto/rand failing is catastrophic and effectively never happens; the
		// fixed fallback still blocks header injection (see sanitizeHeader) and
		// only re-exposes the guessable-boundary case.
		return "vps-scaffold-auth-boundary"
	}
	return "vps-auth-" + hex.EncodeToString(raw[:])
}

// envelopeSender is the MAIL FROM address: the address the From header names
// (fromHeader), read by the same parser, so a comment, a group or white space
// around the "@" cannot make the envelope differ from the header. BuildMIME
// refuses a From that does not parse before Send reaches MAIL FROM, so the
// error is never expected; it stops a send rather than use an empty sender.
func envelopeSender(from string) (string, error) {
	a, err := mail.ParseAddress(from)
	if err != nil {
		return "", ErrFromAddress
	}
	return a.Address, nil
}
