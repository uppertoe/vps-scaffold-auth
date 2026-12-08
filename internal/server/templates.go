package server

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	texttemplate "text/template"
)

//go:embed templates/*.html
var templatesFS embed.FS

// pageData carries everything any page template might need. Unused fields stay
// zero.
type pageData struct {
	Title    string
	Error    string
	Email    string
	Redirect string
	Message  string
	Remember bool
	LogoURL  string
	// LogoType is the logo's content type, for the page's icon link.
	LogoType string
	// Demo is a demonstration build's page view (signin_demo.go); nil in
	// the standard build.
	Demo any
	// CodePlaceholder shows the email code's length in the code box (OTP_LENGTH
	// zeros), filled in by render.
	CodePlaceholder string
	// LoginNotice is an optional operator-set instruction line rendered on the
	// sign-in page (from the LOGIN_NOTICE env var). Rendered auto-escaped as
	// plain text by html/template — never as template.HTML.
	LoginNotice string
	// Identity / LoginURL / BreakGlass / Guest drive the access-denied page.
	// LogoutURL is the sign-out link offered to a guest there, who must sign out
	// before signing in again with an approved address.
	Identity   string
	LoginURL   string
	LogoutURL  string
	BreakGlass bool
	// PersonOnly marks the denial of a break-glass card by a person guard
	// (role_gate_person), which has a line of its own.
	PersonOnly bool
	Guest      bool
	// EmergencyOffer drives the one-tap "Use emergency access" button on the
	// denial page: it appears only when the visitor arrived carrying a valid
	// break-glass offer cookie (they scanned a card while already signed in and
	// their normal identity was then refused). EmergencyLabel names the card; the
	// button POSTs to /break/activate, which mints the emergency session.
	EmergencyOffer bool
	EmergencyLabel string
	// BreakToken is the scanned card's token, carried in the confirmation
	// page's form so that the grant is a POST (break_confirm.html).
	BreakToken string
	// Scan is a card's scan page, drawn with the card's design (card_scan.go).
	Scan *scanView
	// CSRF is the double-submit token embedded in the emergency-access form on
	// the denial page; /break/activate verifies it. Necessary because the offer
	// cookie is SameSite=Lax, which is site- not origin-scoped: a sibling app on
	// the same registrable domain could otherwise forge the activation POST.
	CSRF string
	// NameAddressExample, on the denial page, is set when the signed-in
	// address has no dot before the "@": an example firstname.lastname
	// address at the same domain, shown with a hint to sign in with one.
	NameAddressExample string
	// AddressNotice, on the code page, the signed-in page, the stop after a
	// passkey sign-in and Your passkeys, suggests the person's personal
	// address when the address is not in the form its domain expects
	// (address_form.go).
	AddressNotice *addressNoticeView
	// Invite is an invitation's page (invite_public.go).
	Invite *invitePage
	// IsAdmin surfaces an Admin link on the signed-in /welcome landing for a
	// real (non-break-glass) admin session.
	IsAdmin bool
	// HintDomains is the display string for the domain requirement.
	// RequireDomains carries the raw requirement through to /request.
	HintDomains    string
	RequireDomains string
	// RoleGuard marks a login from a role guard that may not decline early,
	// and RoleHintDomains are the domains it hints (see roleLoginHint). Both
	// are carried to /request as hidden fields.
	RoleGuard       bool
	RoleHintDomains string
	// RoleHint is the sentence that suggests the role's domains.
	RoleHint string
	// GuestAgain marks the sign-in page of a guest sent to sign in again
	// (fresh_auth.go), which suggests no staff domain.
	GuestAgain bool
	// ReauthNotice says why a person was sent to sign in again
	// (reauthNotices), chosen by a fixed code, never text from the URL.
	ReauthNotice string
	// LinkText replaces the message page's "Back to sign in".
	LinkText string
	// LinkHref replaces that link's address, for a page served on an app's
	// host (through /verify), where a relative /login would not reach the
	// gateway.
	LinkHref string
	// SignOutAgain puts a Try again button on the message page that posts
	// the ordinary sign-out once more, carrying Redirect, in place of the
	// link: the sign-out failed and the person is still signed in.
	SignOutAgain bool
	// EmailPlaceholder is the login field's example address, derived from the
	// effective domain (the route requirement, else the staff domains)
	// as you@<domain>; empty falls back to a generic example in the template.
	EmailPlaceholder string
	// Passkey drives the passkey parts of a page (passkeys.go); nil when
	// passkeys are off. A page with one loads /passkey.js, and render widens
	// its Content-Security-Policy to allow that one same-origin script.
	Passkey *passkeyPage
	// PasskeyScript is set by render on the pages allowed to run it.
	PasskeyScript bool
	// CodeScript is set by render on the pages with a code field, which load
	// /code.js to draw the code as boxes (code_entry.go).
	CodeScript bool
	// PoW is a code page's proof-of-work challenge while the site's budget
	// of wrong codes is spent (pow.go). A page with one may also start
	// /pow-worker.js, and render names it in the page's worker-src.
	PoW *powPage
	// ResendWait is how many seconds remain before "Send a new code" can be
	// pressed on the code page, and Resent says a new code was just sent.
	ResendWait int
	Resent     bool
	// OwnSessions is Your sessions (own_sessions.go).
	OwnSessions *ownSessionsView
	// AccountDelete is a guest's confirmation that deletes their account
	// (account_delete.go).
	AccountDelete *accountDeleteView
	// SessionsLink, on the welcome page, links to Your sessions.
	SessionsLink bool
	// Setup is the admin door for an administrator with no authenticator
	// (totp_setup.go).
	Setup *setupPage
	// Workspace is the choice of workspace in a @tenant app
	// (workspaces.go).
	Workspace *workspaceView
}

// passkeyPages are the pages that use /passkey.js when passkeys are on.
var passkeyPages = map[string]bool{"login": true, "passkey_offer": true, "passkeys": true, "totp": true}

// pageScripts is the script-src a page needs: the full address of each script
// it loads, or "" for none.
func (s *Server) pageScripts(data pageData) string {
	var srcs []string
	if data.PasskeyScript {
		srcs = append(srcs, s.publicOrigin()+"/passkey.js")
	}
	if data.CodeScript {
		srcs = append(srcs, s.publicOrigin()+"/code.js")
		if data.PoW != nil {
			srcs = append(srcs, s.powWorkerURL())
		}
	}
	srcs = append(srcs, s.demoScripts(data)...)
	return strings.Join(srcs, " ")
}

// codePages are the pages with a code field, which use /code.js.
var codePages = map[string]bool{"code": true, "invite": true, "totp": true, "totp_setup": true, "passkey_confirm": true,
	// A demonstration build's persona page, whose button sends a proof of
	// work when the site is paused (signin_demo.go); no standard page has
	// this name.
	"demo_start": true}

// pages holds each page template composed with the shared base layout.
type pages map[string]*template.Template

func loadTemplates() (pages, error) {
	base, err := template.ParseFS(templatesFS, "templates/base.html")
	if err != nil {
		return nil, err
	}
	out := make(pages)
	for _, name := range []string{"login", "code", "totp", "message", "denied", "welcome", "logout", "passkey_offer", "passkey_added", "passkeys", "passkey_confirm", "break_confirm", "own_sessions", "account_delete", "totp_setup", "address_stop", "workspace"} {
		t, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := t.ParseFS(templatesFS, "templates/"+name+".html"); err != nil {
			return nil, err
		}
		out[name] = t
	}
	if err := addPages(out, base, publicInvitePages); err != nil {
		return nil, err
	}
	// A demonstration build's pages (signin_demo.go); none in the standard
	// build.
	if err := loadDemoTemplates(out, base); err != nil {
		return nil, err
	}
	return out, nil
}

// addPages parses each page, with the shared files extra, on a clone of
// base.
func addPages(out pages, base *template.Template, names []string, extra ...string) error {
	for _, name := range names {
		t, err := base.Clone()
		if err != nil {
			return err
		}
		files := []string{"templates/" + name + ".html"}
		for _, e := range extra {
			files = append(files, "templates/"+e)
		}
		if _, err := t.ParseFS(templatesFS, files...); err != nil {
			return err
		}
		out[name] = t
	}
	return nil
}

// publicInvitePages and adminInvitePages are the invitation pages.
var (
	publicInvitePages = []string{"invite"}
	adminInvitePages  = []string{"admin_invites", "admin_invite_new"}
)

// loadEmailTemplate parses the code email, the personal notice and the layout
// they share (email_parts.html). It uses text/template (not html/template) on
// purpose: html/template strips HTML comments, which would delete the
// `<!--[if mso]>` conditional "ghost tables" that constrain the card width in
// desktop Outlook. Every string field is HTML-escaped by the caller before
// rendering (see emailLookAt); the colours are computed "#rrggbb" values.
func loadEmailTemplate() (*texttemplate.Template, error) {
	return texttemplate.ParseFS(templatesFS, "templates/email_parts.html", "templates/email_code.html", "templates/email_notice.html")
}

// render writes a page using the base layout. On error it falls back to a plain
// 500 so a template bug never leaks a stack trace.
func (s *Server) render(w http.ResponseWriter, status int, page string, data pageData) {
	// A demonstration build draws its own code page (signin_demo.go). The
	// page's scripts are decided by its name before the rename, so the
	// demonstration's code page loads code.js as the standard one does.
	asked := page
	page = s.demoPage(page, &data)
	t, ok := s.pages[page]
	if !ok {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	data.CodePlaceholder = strings.Repeat("0", s.cfg.OTPLength)
	// Surface the global branding logo on the public auth pages when set.
	if data.LogoURL == "" {
		if b, err := s.publicBranding(context.Background()); err == nil && b.logoVersion != "" {
			data.LogoURL = "/logo.img?v=" + b.logoVersion
			data.LogoType = b.logoType
		}
	}
	// Fill domain-derived UX fields on the login page (hint line + email
	// placeholder), so even a direct visit tells the user which domain to use.
	if page == "login" {
		data.LoginNotice = s.cfg.LoginNotice
		s.applyLoginBranding(context.Background(), &data)
		// Every rendering of the sign-in page carries a fresh passkey challenge,
		// so the phone can offer a saved passkey as soon as the page opens.
		if s.cfg.PasskeysEnabled {
			unknown, allow, gone := "", "", ""
			if data.Passkey != nil {
				unknown, allow, gone = data.Passkey.Unknown, data.Passkey.Allow, data.Passkey.Gone
			}
			data.Passkey = s.passkeyLoginOptions(w)
			if data.Passkey != nil {
				data.Passkey.Unknown, data.Passkey.Allow, data.Passkey.Gone = unknown, allow, gone
			}
		}
	}
	if s.cfg.PasskeysEnabled && passkeyPages[page] && data.Passkey != nil {
		data.PasskeyScript = true
	}
	if codePages[asked] || codePages[page] {
		data.CodeScript = true
	}
	// A page that runs a script may load exactly that script, by its full
	// address on this host, as the admin pages do (adminCSP): nothing else
	// served from this host can be run as a script.
	if scripts := s.pageScripts(data); scripts != "" {
		csp := s.csp + "; script-src " + scripts
		// A page with a proof-of-work challenge may start exactly the one
		// worker that solves it.
		if data.CodeScript && data.PoW != nil {
			csp += "; worker-src " + s.powWorkerURL()
		}
		w.Header().Set("Content-Security-Policy", csp)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := t.ExecuteTemplate(w, "base", data); err != nil {
		// Header already written; best effort.
		fmt.Fprint(w, "internal error")
	}
}
