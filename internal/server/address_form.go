// The expected address form: a domain group may say what form its people's
// personal addresses take, such as first.last. Lists such as a department's
// rosters hold people by that address, so a person who signs in with an
// alias at the same domain is staff but on none of their lists. The sign-in
// pages then suggest the personal address. Nothing is refused and no access
// changes.
//
// On the code page, the notice depends only on the typed address and the
// setting of the address's domain, never on who is on a list, whether a code
// was sent or whether the address is an administrator's, and it is shown
// only at a staff domain, which the sign-in page already names. It therefore
// tells nobody anything the sign-in page does not. Once signed in, an
// administrator sees no notice (signedInAddressNotice).
//
// A passkey sign-in skips the code page, so an address that has the notice
// stops briefly on it after a passkey, and is not offered a passkey after
// an emailed code.

package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// addressForm is one expected form of an address's local part. The forms
// are a closed list, so an administrator chooses one and never writes a
// pattern. A new form is a new entry here, with its label in
// address_form_text.go.
type addressForm struct {
	// Key is what the database stores. It never changes once released.
	Key string
	// Label is the option's name on the domain group's page.
	Label string
	// Example is the form as the notice names it.
	Example string
	// Match reports whether a lower-case local part is in the form.
	Match func(local string) bool
}

var addressForms = []addressForm{
	{Key: "first.last", Label: msgAddressFormFirstLast, Example: "firstname.lastname", Match: matchFirstLast},
}

// lookupAddressForm returns the form stored as key. An empty key is no
// check, and so is a key this release does not know (one a later release
// wrote), so that a rollback never shows a notice it cannot word.
func lookupAddressForm(key string) (addressForm, bool) {
	for _, f := range addressForms {
		if f.Key == key {
			return f, true
		}
	}
	return addressForm{}, false
}

// addressFormLabel is a stored form's option label, or No check.
func addressFormLabel(key string) string {
	if f, ok := lookupAddressForm(key); ok {
		return f.Label
	}
	return msgAddressFormNone
}

// matchFirstLast reports whether local is two or more name parts separated
// by dots. A part is letters (in any script), with hyphens and apostrophes
// allowed inside it but not at either end. The last part may end in ASCII
// digits, as an organisation numbers people who share a name:
// mary-jane.o'brien and john.smith2 match, and smithteam, john2.smith,
// john.2 and .smith do not.
func matchFirstLast(local string) bool {
	parts := strings.Split(local, ".")
	if len(parts) < 2 {
		return false
	}
	parts[len(parts)-1] = strings.TrimRight(parts[len(parts)-1], "0123456789")
	for _, p := range parts {
		r := []rune(p)
		if len(r) == 0 || !unicode.IsLetter(r[0]) || !unicode.IsLetter(r[len(r)-1]) {
			return false
		}
		for _, c := range r {
			if !unicode.IsLetter(c) && c != '-' && c != '\'' {
				return false
			}
		}
	}
	return true
}

// domainForm is the form a staff domain expects, and the organisation name
// of the domain group that set it.
type domainForm struct{ Key, Org string }

// addressFormsByDomain gives each staff domain the form its domain groups
// expect. Only a domain group that holds a role (held, as staffFromGroups
// works it out) counts, for the form and the organisation name both: a group
// that holds no role makes no domain staff, and its name and setting are not
// shown on the sign-in pages (as card_scan.go names only a group that holds
// a role). When several such groups have the domain, the oldest with a form
// set decides (the order of domainGroupsOldestFirst, which is also the order
// the sign-in page names the domains in); a group with No check never
// overrides another's form. The deciding group's organisation name may be
// empty, and the notice then names the domain alone.
func addressFormsByDomain(groups []store.Group, domains map[string][]string, held map[string]bool) map[string]domainForm {
	out := map[string]domainForm{}
	for _, g := range domainGroupsOldestFirst(groups) {
		if !held[g.Name] {
			continue
		}
		if _, ok := lookupAddressForm(g.AddressForm); !ok {
			continue
		}
		for _, d := range domains[g.Name] {
			if _, set := out[d]; !set {
				out[d] = domainForm{Key: g.AddressForm, Org: g.Org}
			}
		}
	}
	return out
}

// addressNoticeView is the notice: the lead, then a link to the sign-in
// page, then the tail. Every part is plain text, escaped by the template.
type addressNoticeView struct {
	Lead, Link, Href, Tail string
}

// addressNotice is the notice for an address whose domain expects a form
// the address is not in, nil for every other address. The link goes to the
// sign-in page with rd, the page's destination, so that signing in again
// lands where the person was going. The sign-in page is shown to a
// signed-in browser too, and a new sign-in replaces the session in this
// browser, so the signed-in page needs no sign-out first.
func (s *Server) addressNotice(ctx context.Context, email, rd string) *addressNoticeView {
	at := strings.LastIndex(email, "@")
	if at <= 0 {
		return nil
	}
	domain := authz.DomainOf(email)
	df := s.roleData(ctx).addressForms[domain]
	f, ok := lookupAddressForm(df.Key)
	if !ok || f.Match(strings.ToLower(email[:at])) {
		return nil
	}
	lead := fmt.Sprintf(msgAddressNoticeDomain, domain, f.Example, domain)
	if df.Org != "" {
		lead = fmt.Sprintf(msgAddressNoticeOrg, df.Org, f.Example, domain)
	}
	return &addressNoticeView{Lead: lead, Link: msgAddressNoticeLink, Href: s.loginURL(rd), Tail: msgAddressNoticeTail}
}

// signedInAddressNotice is the notice for a signed-in person, on the
// signed-in page, the stop after a passkey sign-in and Your passkeys. It is
// the code page's notice, except that an administrator (ADMIN_EMAILS) never
// sees it, and a card's or a guest's session has none: a card has no
// address, and a guest session is not staff, whose apps the notice is
// about. The exemption is applied only here, after sign-in, where the person
// already knows the address is an administrator's; the code page treats
// every address alike, so that it never shows which addresses are
// administrators'.
func (s *Server) signedInAddressNotice(ctx context.Context, email, kind, rd string) *addressNoticeView {
	if kind == session.KindBreakGlass || kind == session.KindGuest || s.isAdminEmail(strings.ToLower(email)) {
		return nil
	}
	return s.addressNotice(ctx, email, rd)
}

// welcomeAddressNotice is the signed-in page's notice for a session.
func (s *Server) welcomeAddressNotice(ctx context.Context, id *session.Identity, rd string) *addressNoticeView {
	return s.signedInAddressNotice(ctx, id.Email, id.Kind, rd)
}

// signedInPath is the brief stop after a passkey sign-in for an address that
// has the notice (handleSignedIn).
const signedInPath = "/signed-in"

// addressStopAfterPasskey reports whether a passkey sign-in to rd should go
// by the stop rather than straight on: the address has the notice, and the
// destination is not the signed-in page, which carries the notice itself.
func (s *Server) addressStopAfterPasskey(ctx context.Context, email, kind, rd string) bool {
	return s.loginRedirect(rd) != s.cfg.PublicURL+"/welcome" && s.signedInAddressNotice(ctx, email, kind, rd) != nil
}

// signedInURL is the stop's address, carrying the sign-in's destination.
func (s *Server) signedInURL(rd string) string {
	return s.cfg.PublicURL + signedInPath + "?rd=" + url.QueryEscape(rd)
}

// handleSignedIn is the brief stop after a passkey sign-in for an address
// that has the notice: the notice, and Continue to where the sign-in was
// going. The passkey sign-in answers with a redirect here (Post/Redirect/
// Get), so that Back from the app, or a reload, lands on this page and never
// re-sends the spent passkey post. The page only informs: it changes
// nothing, and everything on it comes from the session and the validated
// destination. Without a session it sends the browser to sign in. When the
// session's address has no notice (an address in the form, an
// administrator's, a card's or a guest's, or the form has changed since),
// or the destination is the signed-in page, it goes straight on.
//
// Only a top-level navigation (Sec-Fetch-Mode: navigate, or no header, as
// from an older browser) is answered with the stop. Any other request, such
// as a sibling host's no-cors fetch, goes straight to the destination
// without the session being read, so that the answer's shape never tells
// another page whether the session is an alias's.
func (s *Server) handleSignedIn(w http.ResponseWriter, r *http.Request) {
	rd := authz.SafeRedirect(r.URL.Query().Get("rd"), s.cfg.Domain, "")
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" && mode != "navigate" {
		http.Redirect(w, r, s.loginRedirect(rd), http.StatusFound)
		return
	}
	id, ok := s.readSession(r, s.now())
	if !ok {
		http.Redirect(w, r, s.loginURL(rd), http.StatusFound)
		return
	}
	dest := s.loginRedirect(rd)
	n := s.signedInAddressNotice(r.Context(), id.Email, id.Kind, rd)
	if n == nil || dest == s.cfg.PublicURL+"/welcome" {
		http.Redirect(w, r, dest, http.StatusFound)
		return
	}
	s.render(w, http.StatusOK, "address_stop", pageData{Title: msgAddressStopTitle, LinkText: msgAddressStopContinue, Redirect: dest, AddressNotice: n})
}
