package server

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func TestMatchFirstLast(t *testing.T) {
	for local, want := range map[string]bool{
		"first.last":        true,
		"mary-jane.o'brien": true,
		"a.b.c":             true,
		"a.b":               true,
		"zoë.müller":        true, // letters in any script
		"José.garcía":       true, // case does not matter
		"FIRST.LAST":        true,
		"upperteam":         false, // no dot
		"john.smith2":       true,  // a number for a shared name
		"john.smith12":      true,
		"john2.smith":       false, // digits only at the end
		"john.2":            false, // no letters before the number
		"john.smi2th":       false,
		"2john.smith":       false,
		"j0hn.smith":        false,
		"first..last":       false, // an empty part
		".last":             false,
		"first.":            false,
		"-mary.jones":       false, // a hyphen at the end of a part
		"mary.jones-":       false,
		"o'.brien":          false, // an apostrophe at the end of a part
		"first_last":        false,
		"first.last+roster": false,
		"":                  false,
		"名.姓":               true,
	} {
		if got := matchFirstLast(strings.ToLower(local)); got != want {
			t.Errorf("matchFirstLast(%q) = %v, want %v", local, got, want)
		}
	}
}

// Every stored key is a form the setting offers, and no form's key is empty
// (which means no check).
func TestAddressFormsAreClosed(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range addressForms {
		if f.Key == "" || seen[f.Key] || f.Label == "" || f.Example == "" || f.Match == nil {
			t.Errorf("form %+v", f)
		}
		seen[f.Key] = true
		if !f.Match(f.Example) {
			t.Errorf("form %q does not match its own example", f.Key)
		}
	}
	if _, ok := lookupAddressForm("^.*$"); ok {
		t.Error("a pattern was taken for a form")
	}
	if _, ok := lookupAddressForm(""); ok {
		t.Error("no check was taken for a form")
	}
}

// setForm sets a domain group's form in the store and drops the role cache.
func setForm(t *testing.T, srv *Server, group, form string) {
	t.Helper()
	if ok, err := srv.store.SetGroupAddressForm(context.Background(), group, form); err != nil || !ok {
		t.Fatalf("set %s's form: %v, %v", group, ok, err)
	}
	srv.forgetRoles()
}

// codeNotice is the notice's lead for a domain group with no organisation
// name; the code page and the signed-in page share it.
func codeNotice(domain string) string {
	return fmt.Sprintf(msgAddressNoticeDomain, domain, "firstname.lastname", domain)
}

func welcomeNotice(domain string) string { return codeNotice(domain) }

// requestPage posts /request from a fresh browser and returns the code page.
func requestPage(t *testing.T, srv *Server, addr string) (int, string) {
	t.Helper()
	rec := newClient(t, srv.Handler()).postForm("/request", url.Values{"email": {addr}})
	return rec.Code, html.UnescapeString(rec.Body.String())
}

// The code page carries the notice for an address at a staff domain whose
// domain group expects first.last, when the address is not in that form,
// and for no other address.
func TestAddressNoticeOnTheCodePage(t *testing.T) {
	srv, _ := testServer(t) // example.com is staff through staffHarnessGroup
	mustDomainGroup(t, srv, "other", "other.org")
	mustAssign(t, srv, store.RoleAssignment{App: staffHarnessApp, Role: "user", Kind: store.AssignDomainGroup, Ref: "other"})
	setForm(t, srv, staffHarnessGroup, "first.last")

	for addr, want := range map[string]bool{
		"upperteam@example.com":         true,
		"UPPERTEAM@Example.com":         true,
		"john.smith2@example.com":       false, // a number for a shared name
		"john2.smith@example.com":       true,
		"first.last@example.com":        false,
		"Mary-Jane.O'Brien@example.com": false,
		"upperteam@other.org":           false, // a domain with no form
		"upperteam@elsewhere.net":       false, // no domain group
	} {
		code, body := requestPage(t, srv, addr)
		if code != http.StatusOK {
			t.Errorf("%s: status %d", addr, code)
		}
		if got := strings.Contains(body, codeNotice("example.com")); got != want {
			t.Errorf("%s: notice shown = %v, want %v", addr, got, want)
		}
		if !want && strings.Contains(body, `class="sub notice"`) {
			t.Errorf("%s: a notice is shown", addr)
		}
	}

	// No check takes the notice away.
	setForm(t, srv, staffHarnessGroup, "")
	if _, body := requestPage(t, srv, "upperteam@example.com"); strings.Contains(body, codeNotice("example.com")) {
		t.Error("the notice is shown after the form was removed")
	}
}

// A domain group that holds no role makes nobody staff, and the sign-in page
// does not name its domains, so its form shows nothing either: the notice
// would otherwise name a domain that is not public.
func TestAddressNoticeNeedsAStaffDomain(t *testing.T) {
	srv, _ := testServer(t)
	mustDomainGroup(t, srv, "dormant", "dormant.org")
	setForm(t, srv, "dormant", "first.last")
	if _, body := requestPage(t, srv, "upperteam@dormant.org"); strings.Contains(body, "dormant.org address") {
		t.Error("a domain group with no role shows its form")
	}
	// Once another domain group with a role has the domain, the dormant
	// group's form applies: the domain is staff and public.
	mustDomainGroup(t, srv, "live", "dormant.org")
	mustAssign(t, srv, store.RoleAssignment{App: staffHarnessApp, Role: "user", Kind: store.AssignDomainGroup, Ref: "live"})
	srv.forgetRoles()
	if _, body := requestPage(t, srv, "upperteam@dormant.org"); !strings.Contains(body, codeNotice("dormant.org")) {
		t.Error("the form of a group that shares a staff domain does not apply")
	}
}

// When several domain groups have the domain, a group with No check never
// overrides another's form, so the form that is set applies.
func TestAddressFormPrecedence(t *testing.T) {
	groups := []store.Group{
		{Name: "a-old", Kind: store.GroupKindDomain},
		{Name: "b-new", Kind: store.GroupKindDomain, AddressForm: "first.last"},
		{Name: "c-later", Kind: store.GroupKindDomain, AddressForm: "unknown-later-form"},
	}
	domains := map[string][]string{"a-old": {"x.org"}, "b-new": {"x.org", "y.org"}, "c-later": {"z.org"}}
	groups[1].Org = "RCH"
	got := addressFormsByDomain(groups, domains, map[string]bool{"x.org": true, "z.org": true})
	if len(got) != 1 || got["x.org"] != (domainForm{Key: "first.last", Org: "RCH"}) {
		t.Errorf("forms = %v, want only x.org: first.last (y.org is not staff, and z.org's form is unknown)", got)
	}
}

// The code page depends only on the typed address and the public setting:
// an address that was sent a code and the same address that was not (the
// cooldown, the send limit) get the same page, and a permitted and a
// refused address at a domain that is not staff both get no notice.
func TestAddressNoticeIsTheSameWhetherOrNotACodeWasSent(t *testing.T) {
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.RateLimitPerEmail = config.RateLimit{Count: 1, Window: time.Hour}
	})
	setForm(t, srv, staffHarnessGroup, "first.last")

	sender.reset()
	sentCode, sentBody := requestPage(t, srv, "upperteam@example.com")
	if sender.code() == "" {
		t.Fatal("no code was sent the first time")
	}
	sender.reset()
	againCode, againBody := requestPage(t, srv, "upperteam@example.com") // over the send limit: a decoy, nothing sent
	if sender.code() != "" {
		t.Fatal("a code was sent the second time")
	}
	if sentCode != againCode || sentBody != againBody {
		t.Errorf("the page differs: sent %d, not sent %d\n%s\n---\n%s", sentCode, againCode, sentBody, againBody)
	}
	if !strings.Contains(sentBody, codeNotice("example.com")) {
		t.Error("no notice")
	}

	// At a domain that is not staff, a member (who holds a role through a
	// list) and a stranger (a decoy) get the same page shape and no notice,
	// even when a domain group with a form has the domain.
	mustDomainGroup(t, srv, "dormant", "dormant.org")
	setForm(t, srv, "dormant", "first.last")
	mustListWith(t, srv, "rosters", "member@dormant.org")
	mustAssign(t, srv, store.RoleAssignment{App: staffHarnessApp, Role: "user", Kind: store.AssignList, Ref: "rosters"})
	srv.forgetRoles()
	mCode, mBody := requestPage(t, srv, "member@dormant.org")
	sCode, sBody := requestPage(t, srv, "stranger@dormant.org")
	if mCode != sCode {
		t.Errorf("status: member %d, stranger %d", mCode, sCode)
	}
	for _, b := range []string{mBody, sBody} {
		if strings.Contains(b, `class="sub notice"`) {
			t.Error("a notice is shown at a domain that is not staff")
		}
	}
	if strings.Replace(mBody, "member@", "stranger@", -1) != sBody {
		t.Error("the member's and the stranger's pages differ beyond the address")
	}
}

func mustListWith(t *testing.T, srv *Server, name string, members ...string) {
	t.Helper()
	ctx := context.Background()
	if err := srv.store.CreateGroupOfKind(ctx, name, "", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	for _, m := range members {
		if err := srv.store.AddGroupMember(ctx, name, m); err != nil {
			t.Fatal(err)
		}
	}
}

// A wrong code redraws the code page with the notice; the signed-in page
// shows it again, and shows nothing for an address in the form.
func TestAddressNoticeAfterAWrongCodeAndOnTheWelcomePage(t *testing.T) {
	srv, sender := testServer(t)
	setForm(t, srv, staffHarnessGroup, "first.last")

	c := newClient(t, srv.Handler())
	c.postForm("/request", url.Values{"email": {"upperteam@example.com"}})
	rec := c.postForm("/verify-code", url.Values{"code": {"000000"}})
	if body := html.UnescapeString(rec.Body.String()); rec.Code != http.StatusUnauthorized || !strings.Contains(body, codeNotice("example.com")) {
		t.Errorf("wrong code: %d, notice shown = %v", rec.Code, strings.Contains(body, codeNotice("example.com")))
	}

	c = newClient(t, srv.Handler())
	loginAs(t, c, sender, "upperteam@example.com", nil)
	body := html.UnescapeString(c.get("/welcome", nil).Body.String())
	if !strings.Contains(body, welcomeNotice("example.com")) {
		t.Errorf("the welcome page lacks the notice:\n%s", body)
	}
	// The notice changes no access: the session is staff, as without it.
	if id, ok := srv.readSession(withCookies(c), srv.now()); !ok || id.Kind != "" || !strings.HasPrefix(id.Groups, "user") {
		t.Errorf("session = %+v, %v", id, ok)
	}

	c = newClient(t, srv.Handler())
	loginAs(t, c, sender, "first.last@example.com", nil)
	if body := c.get("/welcome", nil).Body.String(); strings.Contains(body, `class="sub notice"`) {
		t.Error("the welcome page shows a notice for an address in the form")
	}
}

// withCookies is a request carrying the client's cookies, to read its
// session.
func withCookies(c *client) *http.Request {
	req, _ := http.NewRequest(http.MethodGet, "https://auth.example.com/welcome", nil)
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	return req
}

// The setting is on a domain group's page. Saving it needs the CSRF token,
// takes only a known form, is audited and emails the other administrators.
func TestAddressFormSetting(t *testing.T) {
	srv, sender, c := appsAdmin(t)
	ctx := context.Background()
	mustDomainGroup(t, srv, "rch", "rch.org.au")
	if _, err := srv.store.UpdateGroupLabel(ctx, "rch", "RCH Staff"); err != nil {
		t.Fatal(err)
	}
	mustListWith(t, srv, "rch-registrars")
	tok := csrfOf(t, c, "/admin/groups/rch")

	page := html.UnescapeString(c.get("/admin/groups/rch", nil).Body.String())
	for _, want := range []string{msgAddressFormLabel, msgAddressFormHint, msgAddressFormButton,
		`<option value="" selected>` + msgAddressFormNone, `<option value="first.last">` + msgAddressFormFirstLast} {
		if !strings.Contains(page, want) {
			t.Errorf("the group page lacks %q", want)
		}
	}
	if list := c.get("/admin/groups/rch-registrars", nil).Body.String(); strings.Contains(list, msgAddressFormLabel) {
		t.Error("a list offers the setting")
	}

	form := func() string {
		gs, _ := srv.store.ListGroups(ctx)
		for _, g := range gs {
			if g.Name == "rch" {
				return g.AddressForm
			}
		}
		return "?"
	}
	if rec := c.postForm("/admin/groups/rch/address-form", url.Values{"form": {"first.last"}}); rec.Code != http.StatusForbidden || form() != "" {
		t.Errorf("without CSRF: %d, form %q", rec.Code, form())
	}
	if rec := c.postForm("/admin/groups/rch/address-form", url.Values{"csrf": {tok}, "form": {"^.*$"}}); rec.Code != http.StatusBadRequest || form() != "" {
		t.Errorf("a pattern: %d, form %q", rec.Code, form())
	}
	if rec := c.postForm("/admin/groups/rch-registrars/address-form", url.Values{"csrf": {tok}, "form": {"first.last"}}); rec.Code != http.StatusNotFound {
		t.Errorf("a list: %d", rec.Code)
	}

	clearNotices(sender, 0)
	rec := c.postForm("/admin/groups/rch/address-form", url.Values{"csrf": {tok}, "form": {"first.last"}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/groups/rch" || form() != "first.last" {
		t.Fatalf("save: %d to %q, form %q", rec.Code, rec.Header().Get("Location"), form())
	}
	page = html.UnescapeString(c.get("/admin/groups/rch", nil).Body.String())
	if !strings.Contains(page, msgAddressFormSaved) || !strings.Contains(page, `<option value="first.last" selected>`) {
		t.Error("the saved form or the notice is missing")
	}
	mail := noticesAfter(sender, 1)
	if len(mail) != 1 || mail[0].To != "boss@example.com" ||
		mail[0].Subject != fmt.Sprintf(msgAddressFormSubject, "RCH Staff") ||
		!strings.Contains(mail[0].Text, "- "+fmt.Sprintf(msgAddressFormLine, msgAddressFormFirstLast)) {
		t.Fatalf("mail = %+v", mail)
	}

	// Saving the same form again changes nothing, records nothing and emails
	// nobody.
	clearNotices(sender, 0)
	c.postForm("/admin/groups/rch/address-form", url.Values{"csrf": {tok}, "form": {"first.last"}})
	if mail := noticesAfter(sender, 0); len(mail) != 0 {
		t.Errorf("an unchanged save emailed %+v", mail)
	}

	clearNotices(sender, 0)
	c.postForm("/admin/groups/rch/address-form", url.Values{"csrf": {tok}, "form": {""}})
	if form() != "" {
		t.Errorf("no check left %q", form())
	}
	if mail := noticesAfter(sender, 1); len(mail) != 1 || !strings.Contains(mail[0].Text, fmt.Sprintf(msgAddressFormLine, msgAddressFormNone)) {
		t.Errorf("mail = %+v", mail)
	}

	events, _ := srv.store.ListAdminEvents(ctx, 50, 0)
	var details []string
	for _, e := range events {
		if e.Action == store.AdminActionGroupAddressForm {
			details = append(details, e.Target+"="+e.Detail)
		}
	}
	if strings.Join(details, ",") != "rch=,rch=first.last" {
		t.Errorf("audited = %v", details)
	}
	if audit := html.UnescapeString(c.get("/admin/audit", nil).Body.String()); !strings.Contains(audit, msgAddressFormAudit) {
		t.Error("the audit page does not label the change")
	}
}

// A local part in the first.last form has a dot, starts with a letter, ends
// with a letter or with digits after a letter, and holds nothing else but
// letters, dots, hyphens and apostrophes, with a letter on each side of
// every dot.
func FuzzMatchFirstLast(f *testing.F) {
	for _, s := range []string{"first.last", "mary-jane.o'brien", "upperteam", "a.b.c", "john.smith2", "zoë.müller", "a..b", "<b>.x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, local string) {
		if !matchFirstLast(local) {
			return
		}
		r := []rune(local)
		r = []rune(strings.TrimRight(local, "0123456789"))
		if !strings.Contains(local, ".") || len(r) == 0 || !unicode.IsLetter(r[0]) || !unicode.IsLetter(r[len(r)-1]) {
			t.Fatalf("%q matched", local)
		}
		for i, c := range r {
			if c == '.' && (!unicode.IsLetter(r[i-1]) || !unicode.IsLetter(r[i+1])) {
				t.Fatalf("%q matched with a dot beside a non-letter", local)
			}
			if !unicode.IsLetter(c) && c != '.' && c != '-' && c != '\'' {
				t.Fatalf("%q matched with %q", local, c)
			}
		}
	})
}

// The notice names the domain group's organisation when it has one, and its
// link returns to the sign-in page with the same destination, on the code
// page and on the signed-in page.
func TestAddressNoticeWordingAndLink(t *testing.T) {
	srv, sender := testServer(t)
	setForm(t, srv, staffHarnessGroup, "first.last")
	if ok, err := srv.store.SetGroupOrg(context.Background(), staffHarnessGroup, "RCH"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	srv.forgetRoles()
	rd := "https://app.example.com/rosters?week=2"
	rec := newClient(t, srv.Handler()).postForm("/request", url.Values{"email": {"upperteam@example.com"}, "rd": {rd}})
	body := html.UnescapeString(rec.Body.String())
	want := `<p class="sub notice">Some RCH apps need your firstname.lastname@example.com address. <a href="/login?rd=` + url.QueryEscape(rd) + `"><strong>` +
		msgAddressNoticeLink + `</strong></a> ` + msgAddressNoticeTail + `</p>`
	// The template writes the URL's & as &amp;; unescaping the body above
	// turns it back.
	want = strings.Replace(want, `href="/login`, `href="https://auth.example.com/login`, 1)
	if !strings.Contains(body, want) {
		t.Errorf("the code page lacks\n%s\nin\n%s", want, body)
	}

	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "upperteam@example.com", nil)
	body = html.UnescapeString(c.get("/welcome", nil).Body.String())
	if !strings.Contains(body, "Some RCH apps need your firstname.lastname@example.com address.") ||
		!strings.Contains(body, `href="https://auth.example.com/login?rd=`+url.QueryEscape("https://app.example.com/")+`"`) {
		t.Errorf("the welcome notice or its link is wrong:\n%s", body)
	}
	// The sign-in page is shown to the signed-in browser, so the link works
	// without signing out first.
	if rec := c.get("/login?rd="+url.QueryEscape("https://app.example.com/"), nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="email"`) {
		t.Errorf("the sign-in page for a signed-in browser: %d", rec.Code)
	}
}
