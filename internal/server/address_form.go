// The expected address form: a domain group may say what form its people's
// personal addresses take, such as first.last. Lists such as a department's
// rosters hold people by that address, so a person who signs in with an
// alias at the same domain is staff but on none of their lists. The sign-in
// pages then suggest the personal address. Nothing is refused and no access
// changes.
//
// The notice depends only on the typed address and the setting of the
// address's domain, never on who is on a list or whether a code was sent,
// and it is shown only at a staff domain, which the sign-in page already
// names. It therefore tells nobody anything the sign-in page does not.

package server

import (
	"context"
	"fmt"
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
// mary-jane.o'brien and john.smith2 match, and upperteam, john2.smith,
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

// welcomeAddressNotice is the signed-in page's notice for a session's
// address. A card's session has no address.
func (s *Server) welcomeAddressNotice(ctx context.Context, id *session.Identity, rd string) *addressNoticeView {
	if id.Kind == session.KindBreakGlass {
		return nil
	}
	return s.addressNotice(ctx, id.Email, rd)
}
