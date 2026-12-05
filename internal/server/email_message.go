package server

import (
	"bytes"
	"context"
	"fmt"
	"html"
	"log"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
)

// The code email's sentences, approved by the owner. The plain-text
// alternative carries the same sentences in the same order.
const (
	msgCodeHeading   = "Your sign-in code"
	msgCodeLabel     = "Sign-in" // shown in capitals by the layout
	msgCodePreheader = "Your sign-in code is %s. It expires at %s."
	msgCodeExpires   = "This code expires at %s."
	msgCodeWhere     = "Enter this code only at %s to finish signing in."
	msgCodeFrom      = "The code was requested from %s at %s."
	msgCodeAt        = "The code was requested at %s."
	msgCodeIgnore    = "If you did not request it, you can ignore this email, because nobody can sign in without the code."
)

// codeEmailData is the view model for the code email template. The template
// renders with text/template, which does not escape, so every string is
// HTML-escaped by buildCodeEmailAt (and emailLookAt); the code halves are
// server-generated digits.
type codeEmailData struct {
	emailLook
	Heading, Preheader      string
	CodeA, CodeB, Spoken    string
	Expires, Requested      string
	Ignore, Footer          string
	WhereBefore, WhereAfter string // the note's text either side of the host
}

// buildCodeEmail composes the code email for an address, for a request with
// no known device at the current time.
func (s *Server) buildCodeEmail(ctx context.Context, to, code string) email.Message {
	return s.buildCodeEmailAt(ctx, to, code, s.publicOrigin(), "", s.now())
}

// buildCodeEmailAt composes the code email (HTML and plain text). origin is
// the gateway's public origin and device the requesting browser's
// deviceSummary, both read on the request goroutine; now is the request's
// time, from which the code's expiry follows. The detached sender goroutine
// calls it, so it must not read s.now (see publicBrandingAt).
func (s *Server) buildCodeEmailAt(ctx context.Context, to, code, origin, device string, now time.Time) email.Message {
	host := originHost(origin)
	at, until := s.clockTime(now), s.clockTime(now.Add(s.cfg.OTPTTL))
	expires := fmt.Sprintf(msgCodeExpires, until)
	requested := fmt.Sprintf(msgCodeAt, at)
	if device = strings.TrimSpace(device); device != "" {
		requested = fmt.Sprintf(msgCodeFrom, device, at)
	}
	where := fmt.Sprintf(msgCodeWhere, host)
	before, after, _ := strings.Cut(msgCodeWhere, "%s")
	half := (len(code) + 1) / 2

	footer := host
	if b := strings.TrimSpace(s.cfg.BrandName); b != "" {
		footer = b + " · " + host
	}

	esc := html.EscapeString
	htmlBody := s.renderCodeEmailHTML(codeEmailData{
		emailLook:   s.emailLookAt(ctx, origin, msgCodeLabel, now),
		Heading:     esc(msgCodeHeading),
		Preheader:   esc(fmt.Sprintf(msgCodePreheader, code, until)),
		CodeA:       esc(code[:half]),
		CodeB:       esc(code[half:]),
		Spoken:      esc(strings.Join(strings.Split(code, ""), " ")),
		Expires:     esc(expires),
		Requested:   esc(requested),
		Ignore:      esc(msgCodeIgnore),
		WhereBefore: esc(before),
		WhereAfter:  esc(after),
		Footer:      esc(footer),
	}, code, expires)

	// The plain text has the same sentences in the same order, with the code
	// on its own line, ungrouped.
	text := strings.Join([]string{msgCodeHeading, code, expires, where, requested, msgCodeIgnore, footer}, "\n\n") + "\n"

	// Subject from the configured template (default "{code} is your sign-in
	// code"). Leading with the code keeps it visible in the inbox list and
	// notification preview without opening the mail; a deployment that
	// overrides OTP_EMAIL_SUBJECT to a branded string with no {code} trades
	// that away. Both substituted values are safe in the header: code is a
	// server-generated numeric string and brand is operator-set config, and
	// the email package's sanitizeHeader strips CRLF as defence in depth.
	subject := strings.ReplaceAll(s.cfg.OTPEmailSubject, "{code}", code)
	subject = strings.ReplaceAll(subject, "{brand}", s.cfg.BrandName)
	if strings.TrimSpace(subject) == "" {
		subject = fmt.Sprintf("%s is your sign-in code", code)
	}
	return email.Message{To: to, Subject: subject, Text: text, HTML: htmlBody, OTPCode: code, OTPOrigin: origin}
}

// clockTime is a time of day in the display timezone, as "3:20 pm".
func (s *Server) clockTime(t time.Time) string {
	return strings.ToLower(t.In(s.tzloc()).Format("3:04 pm"))
}

// renderCodeEmailHTML executes the email template, falling back to a minimal
// inline body if rendering ever fails (so a template bug can't block a login).
func (s *Server) renderCodeEmailHTML(data codeEmailData, code, expires string) string {
	var buf bytes.Buffer
	if err := s.emailTmpl.ExecuteTemplate(&buf, "email_code", data); err != nil {
		log.Printf("render code email: %v", err)
		// code is a server-generated numeric string and expires is built
		// from a time, so this is injection-safe.
		return fmt.Sprintf(`<div style="font-family:sans-serif;max-width:420px;margin:auto">`+
			`<p>Your sign-in code:</p>`+
			`<p style="font-size:28px;font-weight:700;letter-spacing:.2em">%s</p>`+
			`<p style="color:#666">%s</p></div>`, code, html.EscapeString(expires))
	}
	return buf.String()
}
