// The shared layout for every email but the sign-in code's: a heading, then
// blocks (paragraphs, a quoted note, a list, a grid of facts, a button), in
// the code email's brand header, type, spacing, colours and dark mode.

package server

import (
	"bytes"
	"context"
	"fmt"
	"html"
	"log/slog"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The kinds of block a notice is made of (templates/email_notice.html).
const (
	blockPara   = "p"      // a sentence or two in the body type
	blockMuted  = "muted"  // a smaller, quieter line, as the code email's last lines
	blockNote   = "note"   // a quoted panel with the accent rule, as the code email's host line
	blockList   = "list"   // one row for each item
	blockFacts  = "facts"  // a fixed grid of label and value, a missing value shown as a dash
	blockButton = "button" // a button, after its lead sentence when there is one
)

// emailBlock is one block of a notice, in raw text: renderNoticeHTML escapes
// every string once, so a caller never escapes and never passes HTML.
type emailBlock struct {
	Kind  string
	Text  string      // the paragraph; a button's lead sentence, or ""
	Items []string    // a list's rows
	Facts []emailFact // a grid's rows, in a fixed order
	Label string      // a button's label
	Link  string      // a button's address
}

type emailFact struct{ Label, Value string }

// noticeEmailData is the view model for the notice template. The template
// renders with text/template, which does not escape, so every string is
// HTML-escaped by renderNoticeHTML (and emailLookAt).
type noticeEmailData struct {
	emailLook
	Heading, Preheader string
	Blocks             []noticeBlock
}

// noticeBlock is an emailBlock escaped, with what the template needs to space
// it: Last drops its bottom margin, and AfterText sets a button a little
// further from the line above it.
type noticeBlock struct {
	emailBlock
	Last, AfterText bool
}

func para(text string) emailBlock  { return emailBlock{Kind: blockPara, Text: text} }
func muted(text string) emailBlock { return emailBlock{Kind: blockMuted, Text: text} }
func button(lead, label, link string) emailBlock {
	return emailBlock{Kind: blockButton, Text: lead, Label: label, Link: link}
}

// renderNoticeHTML lays a notice out in the shared design and the admin
// branding's colours, falling back to plain paragraphs if the template ever
// fails, so that the notice is still sent. The preheader is the line a mail
// app shows beside the subject in the inbox: the notice's first sentence.
func (s *Server) renderNoticeHTML(heading, preheader string, blocks []emailBlock, now time.Time) string {
	return s.renderNoticeHTMLAt(s.publicOrigin(), heading, preheader, blocks, now)
}

// renderNoticeHTMLAt is renderNoticeHTML for a goroutine off the request,
// which must not read the clock or the origin itself (see publicBrandingAt).
func (s *Server) renderNoticeHTMLAt(origin, heading, preheader string, blocks []emailBlock, now time.Time) string {
	esc := html.EscapeString
	data := noticeEmailData{
		emailLook: s.emailLookAt(context.Background(), origin, "", now),
		Heading:   esc(heading),
		Preheader: esc(preheader),
	}
	for i, b := range blocks {
		e := emailBlock{Kind: b.Kind, Text: esc(b.Text), Label: esc(b.Label), Link: esc(b.Link)}
		for _, it := range b.Items {
			e.Items = append(e.Items, esc(it))
		}
		for _, f := range b.Facts {
			e.Facts = append(e.Facts, emailFact{Label: esc(f.Label), Value: esc(f.Value)})
		}
		data.Blocks = append(data.Blocks, noticeBlock{emailBlock: e, Last: i == len(blocks)-1, AfterText: i > 0 || b.Text != ""})
	}
	var buf bytes.Buffer
	err := s.emailTmpl.ExecuteTemplate(&buf, "email_notice", data)
	if err == nil {
		return buf.String()
	}
	slog.Error("render notice email", "err", logErr(err))
	return noticeFallbackHTML(heading, blocks)
}

// noticeFallbackHTML is a notice as plain paragraphs, for a template that
// failed: the heading, then each block's text, each list row and fact, and
// each button as a link.
func noticeFallbackHTML(heading string, blocks []emailBlock) string {
	esc := html.EscapeString
	out := `<h1>` + esc(heading) + `</h1>`
	for _, b := range blocks {
		if b.Text != "" {
			out += `<p>` + esc(b.Text) + `</p>`
		}
		for _, it := range b.Items {
			out += `<p>` + esc(it) + `</p>`
		}
		for _, f := range b.Facts {
			out += `<p>` + esc(f.Label) + `: ` + esc(f.Value) + `</p>`
		}
		if b.Link != "" {
			out += `<p><a href="` + esc(b.Link) + `">` + esc(b.Label) + `</a></p>`
		}
	}
	return out
}

// personalNotice is an email to the account holder about a change to their
// account (a passkey added or removed, sessions signed out, a new browser):
// a heading, up to three sentences and a button to the page where they can
// check it. A notice with no notYou line or no link leaves each out. The
// plain text has the same sentences in the same order, the button as its
// label and address.
func (s *Server) personalNotice(to, subject, first, ok, notYou, linkLabel, link string, now time.Time) email.Message {
	text := first + "\n\n" + ok + "\n"
	blocks := []emailBlock{para(first), para(ok)}
	if notYou != "" {
		text += "\n" + notYou + "\n"
		blocks = append(blocks, para(notYou))
	}
	if link != "" {
		text += "\n" + linkLabel + ": " + link + "\n"
		blocks = append(blocks, button("", linkLabel, link))
	}
	return email.Message{To: to, Subject: subject, Text: text, HTML: s.renderNoticeHTML(subject, first, blocks, now)}
}

// The owner's approved wording for the administrators' email about a card's
// use.
const (
	msgCardUsedSubject  = "The break-glass card for %s was used"
	msgCardUsedFirst    = "The break-glass card for %s was scanned on %s."
	msgCardUsedGranted  = "Access granted"
	msgCardUsedRefused  = "Access refused"
	msgCardUsedNoDevice = "Unknown device"
)

// cardUseOutcome words a scan's outcome for the email. Only a grant is
// emailed today (handleBreakGlassGrant); every other outcome grants
// nothing, so it reads as a refusal.
func cardUseOutcome(outcome string) string {
	if outcome == store.OutcomeGranted {
		return msgCardUsedGranted
	}
	return msgCardUsedRefused
}

// breakGlassUseEmail writes the administrators' email about a card's use:
// the opening sentence, then a fixed grid of the card, the outcome, the
// device, the address and the time, in the display time zone. The plain text
// carries the same facts as lines. The device is deviceSummary's short form,
// never the raw User-Agent, which only the webhook carries. origin is read
// on the request goroutine. The function runs on the email's own and reads
// no clock: besides configuration, it reads the branding through
// publicBrandingAt's cache, which reads s.store on a miss, as the code
// email does.
func (s *Server) breakGlassUseEmail(origin string) func(ev breakglass.UseEvent) (subject, text, html string) {
	return func(ev breakglass.UseEvent) (string, string, string) {
		subject := fmt.Sprintf(msgCardUsedSubject, ev.Label)
		stamp := s.noticeStamp(ev.Time)
		first := fmt.Sprintf(msgCardUsedFirst, ev.Label, stamp)
		device := deviceSummary(ev.UserAgent)
		if device == "" {
			device = msgCardUsedNoDevice
		}
		grid := emailBlock{Kind: blockFacts, Facts: []emailFact{
			{"Card", ev.Label},
			{"Outcome", cardUseOutcome(ev.Outcome)},
			{"Device", device},
			{"Address", ev.ClientIP},
			{"Time", stamp},
		}}
		text := first + "\n\n"
		for _, f := range grid.Facts {
			text += f.Label + ": " + f.Value + "\n"
		}
		return subject, text, s.renderNoticeHTMLAt(origin, subject, first, []emailBlock{para(first), grid}, ev.Time)
	}
}
