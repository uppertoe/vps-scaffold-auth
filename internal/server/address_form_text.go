package server

import "github.com/uppertoe/vps-scaffold-auth/internal/store"

// The expected address form's strings. Every string in this file awaits the
// owner's approval.

// The notice shown when an address at a staff domain is not in the form its
// domain group expects, on the code page and the signed-in page. The lead is
// followed by the link, then the tail. In the lead, the %s are the domain
// group's organisation name (or, without one, the domain), the form's
// example and the domain: "Some apps at Example Health need your
// firstname.lastname@rdh.org.example address."
const (
	msgAddressNoticeOrg    = "Some apps at %s need your %s@%s address."
	msgAddressNoticeDomain = "Some apps at %s need your %s@%s address."
	msgAddressNoticeLink   = "Sign in again with that address"
	msgAddressNoticeTail   = "for full access."
)

// The brief stop after a passkey sign-in for an address that has the notice:
// the page's title and heading, and the link to the destination.
const (
	msgAddressStopTitle    = "Signed in"
	msgAddressStopContinue = "Continue"
)

// The setting on a domain group's page, its notice, its audit label and the
// email to the other administrators.
const (
	msgAddressFormLabel     = "Address form"
	msgAddressFormNone      = "No check"
	msgAddressFormFirstLast = "firstname.lastname"
	msgAddressFormHint      = "Addresses in another form are asked to sign in again with this form. Nobody is refused."
	msgAddressFormButton    = "Save the form"
	msgAddressFormSaved     = "The address form has been saved."
	msgAddressFormAudit     = "Address form changed"
	// The email's subject; %s is the group's name.
	msgAddressFormSubject = "The address form for %s has changed."
	// The email's line; %s is the option chosen, such as firstname.lastname.
	msgAddressFormLine = "Set the address form to %s"
)

// addressFormCopy is the setting's wording and options, for the template.
type addressFormCopy struct {
	Label, Hint, Button, None string
	Options                   []addressFormOption
}

// addressFormOption is one choice in the setting, other than No check.
type addressFormOption struct{ Key, Label string }

func addressFormText() addressFormCopy {
	c := addressFormCopy{Label: msgAddressFormLabel, Hint: msgAddressFormHint, Button: msgAddressFormButton, None: msgAddressFormNone}
	for _, f := range addressForms {
		c.Options = append(c.Options, addressFormOption{Key: f.Key, Label: f.Label})
	}
	return c
}

func init() {
	adminNotices["address-form-saved"] = msgAddressFormSaved
	adminActionLabels[store.AdminActionGroupAddressForm] = msgAddressFormAudit
}
