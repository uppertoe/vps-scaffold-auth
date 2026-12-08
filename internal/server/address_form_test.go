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
		"smithteam":         false, // no dot
		"john.smith2":       true,  // a number for a shared name
		"john.smith12":      true,
		"john.smith٢":       false, // digits other than ASCII
		"john.smith２":       false,
		"john.smith²":       false,
		"john.smithⅡ":       false,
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
	standardOnly(t)         // signs in through /request, which the demonstration build closes
	srv, _ := testServer(t) // example.com is staff through staffHarnessGroup
	mustDomainGroup(t, srv, "other", "other.org")
	mustAssign(t, srv, store.RoleAssignment{App: staffHarnessApp, Role: "user", Kind: store.AssignDomainGroup, Ref: "other"})
	setForm(t, srv, staffHarnessGroup, "first.last")

	for addr, want := range map[string]bool{
		"smithteam@example.com":         true,
		"SMITHTEAM@Example.com":         true,
		"john.smith2@example.com":       false, // a number for a shared name
		"john2.smith@example.com":       true,
		"first.last@example.com":        false,
		"Mary-Jane.O'Brien@example.com": false,
		"smithteam@other.org":           false, // a domain with no form
		"smithteam@elsewhere.net":       false, // no domain group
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
	if _, body := requestPage(t, srv, "smithteam@example.com"); strings.Contains(body, codeNotice("example.com")) {
		t.Error("the notice is shown after the form was removed")
	}
}

// A domain group that holds no role makes nobody staff, and the sign-in page
// names neither its domains nor its organisation, so its form and its name
// show nothing, even on a domain another group's role makes staff.
func TestAddressNoticeNeedsAGroupThatHoldsARole(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _ := testServer(t)
	ctx := context.Background()
	mustDomainGroup(t, srv, "aaa-dormant", "shared.org")
	if ok, err := srv.store.SetGroupOrg(ctx, "aaa-dormant", "SecretOrg"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	setForm(t, srv, "aaa-dormant", "first.last")
	if _, body := requestPage(t, srv, "alias@shared.org"); strings.Contains(body, `class="sub notice"`) {
		t.Error("a domain group with no role shows its form")
	}
	// Another group's role makes the domain staff. The dormant group is
	// older and has a form and a name, but neither is used.
	mustDomainGroup(t, srv, "zzz-live", "shared.org")
	mustAssign(t, srv, store.RoleAssignment{App: staffHarnessApp, Role: "user", Kind: store.AssignDomainGroup, Ref: "zzz-live"})
	srv.forgetRoles()
	_, body := requestPage(t, srv, "alias@shared.org")
	if strings.Contains(body, `class="sub notice"`) || strings.Contains(body, "SecretOrg") {
		t.Errorf("the dormant group's form or name is used:\n%s", body)
	}
	// Once the group that holds the role sets a form, its own wording is
	// used: it has no organisation name, so the domain alone.
	setForm(t, srv, "zzz-live", "first.last")
	_, body = requestPage(t, srv, "alias@shared.org")
	if !strings.Contains(body, codeNotice("shared.org")) || strings.Contains(body, "SecretOrg") {
		t.Errorf("the notice is not the live group's:\n%s", body)
	}
}

// Only a group that holds a role counts. Among those, the oldest with a form
// decides the form and the organisation name; a group with No check never
// overrides another's form, and a form this release does not know is none.
func TestAddressFormPrecedence(t *testing.T) {
	t0 := time.Unix(1000, 0)
	groups := []store.Group{
		{Name: "a-nocheck", Kind: store.GroupKindDomain, Org: "NoCheck", CreatedAt: t0},
		{Name: "z-oldest", Kind: store.GroupKindDomain, Org: "Oldest", AddressForm: "first.last", CreatedAt: t0.Add(time.Second)},
		{Name: "b-newer", Kind: store.GroupKindDomain, Org: "Newer", AddressForm: "first.last", CreatedAt: t0.Add(2 * time.Second)},
		{Name: "c-dormant", Kind: store.GroupKindDomain, Org: "Dormant", AddressForm: "first.last", CreatedAt: t0.Add(-time.Second)},
		{Name: "d-later", Kind: store.GroupKindDomain, Org: "Later", AddressForm: "unknown-later-form", CreatedAt: t0},
	}
	domains := map[string][]string{
		"a-nocheck": {"x.org"}, "z-oldest": {"x.org"}, "b-newer": {"x.org", "y.org"},
		"c-dormant": {"x.org", "w.org"}, "d-later": {"z.org"},
	}
	held := map[string]bool{"a-nocheck": true, "z-oldest": true, "b-newer": true, "d-later": true}
	got := addressFormsByDomain(groups, domains, held)
	want := map[string]domainForm{
		"x.org": {Key: "first.last", Org: "Oldest"}, // older than b-newer, though later by name
		"y.org": {Key: "first.last", Org: "Newer"},
	}
	if len(got) != len(want) || got["x.org"] != want["x.org"] || got["y.org"] != want["y.org"] {
		t.Errorf("forms = %v, want %v (w.org's only group holds no role, z.org's form is unknown)", got, want)
	}
}

// Two groups that both hold a role and both set a form, created in the same
// second: the one first by name decides, and its organisation is named.
func TestAddressFormPrecedenceThroughTheServer(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _ := testServer(t)
	ctx := context.Background()
	for _, g := range []struct{ name, org string }{{"beta-staff", "Beta"}, {"alpha-staff", "Alpha"}} {
		mustDomainGroup(t, srv, g.name, "both.org")
		mustAssign(t, srv, store.RoleAssignment{App: staffHarnessApp, Role: "user", Kind: store.AssignDomainGroup, Ref: g.name})
		if ok, err := srv.store.SetGroupOrg(ctx, g.name, g.org); err != nil || !ok {
			t.Fatal(ok, err)
		}
		setForm(t, srv, g.name, "first.last")
	}
	gs, _ := srv.store.ListGroups(ctx)
	created := map[string]time.Time{}
	for _, g := range gs {
		created[g.Name] = g.CreatedAt
	}
	want := "Alpha"
	if created["beta-staff"].Before(created["alpha-staff"]) {
		want = "Beta" // the clock ticked between the two: the older decides
	}
	_, body := requestPage(t, srv, "alias@both.org")
	if !strings.Contains(body, "Some apps at "+want+" need your firstname.lastname@both.org address.") {
		t.Errorf("want %s named:\n%s", want, body)
	}
}

// The code page depends only on the typed address and the public setting:
// an address that was sent a code and the same address that was not (the
// cooldown, the send limit) get the same page, and a permitted and a
// refused address at a domain that is not staff both get no notice.
func TestAddressNoticeIsTheSameWhetherOrNotACodeWasSent(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.RateLimitPerEmail = config.RateLimit{Count: 1, Window: time.Hour}
	})
	setForm(t, srv, staffHarnessGroup, "first.last")

	sender.reset()
	sentCode, sentBody := requestPage(t, srv, "smithteam@example.com")
	if sender.code() == "" {
		t.Fatal("no code was sent the first time")
	}
	sender.reset()
	againCode, againBody := requestPage(t, srv, "smithteam@example.com") // over the send limit: a decoy, nothing sent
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
		if err := addGroupMember(ctx, srv.store, name, m); err != nil {
			t.Fatal(err)
		}
	}
}

// A wrong code redraws the code page with the notice; the signed-in page
// shows it again, and shows nothing for an address in the form.
func TestAddressNoticeAfterAWrongCodeAndOnTheWelcomePage(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	setForm(t, srv, staffHarnessGroup, "first.last")

	c := newClient(t, srv.Handler())
	c.postForm("/request", url.Values{"email": {"smithteam@example.com"}})
	// The code is sent in the background: wait for it, or it can land after
	// loginAs below has cleared the sender and be taken for the fresh code.
	if sender.code() == "" {
		t.Fatal("no code was sent for the first request")
	}
	rec := c.postForm("/verify-code", url.Values{"code": {"000000"}})
	if body := html.UnescapeString(rec.Body.String()); rec.Code != http.StatusUnauthorized || !strings.Contains(body, codeNotice("example.com")) {
		t.Errorf("wrong code: %d, notice shown = %v", rec.Code, strings.Contains(body, codeNotice("example.com")))
	}

	c = newClient(t, srv.Handler())
	loginAs(t, c, sender, "smithteam@example.com", nil)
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
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := appsAdmin(t)
	ctx := context.Background()
	mustDomainGroup(t, srv, "rdh", "rdh.org.example")
	if _, err := srv.store.UpdateGroupLabel(ctx, "rdh", "RDH Staff"); err != nil {
		t.Fatal(err)
	}
	mustListWith(t, srv, "rdh-relievers")
	tok := csrfOf(t, c, "/admin/groups/rdh")

	page := html.UnescapeString(c.get("/admin/groups/rdh", nil).Body.String())
	for _, want := range []string{msgAddressFormLabel, msgAddressFormHint, msgAddressFormButton,
		`<option value="" selected>` + msgAddressFormNone, `<option value="first.last">` + msgAddressFormFirstLast} {
		if !strings.Contains(page, want) {
			t.Errorf("the group page lacks %q", want)
		}
	}
	if list := c.get("/admin/groups/rdh-relievers", nil).Body.String(); strings.Contains(list, msgAddressFormLabel) {
		t.Error("a list offers the setting")
	}

	form := func() string {
		gs, _ := srv.store.ListGroups(ctx)
		for _, g := range gs {
			if g.Name == "rdh" {
				return g.AddressForm
			}
		}
		return "?"
	}
	if rec := c.postForm("/admin/groups/rdh/address-form", url.Values{"form": {"first.last"}}); rec.Code != http.StatusForbidden || form() != "" {
		t.Errorf("without CSRF: %d, form %q", rec.Code, form())
	}
	if rec := c.postForm("/admin/groups/rdh/address-form", url.Values{"csrf": {tok}, "form": {"^.*$"}}); rec.Code != http.StatusBadRequest || form() != "" {
		t.Errorf("a pattern: %d, form %q", rec.Code, form())
	}
	if rec := c.postForm("/admin/groups/rdh-relievers/address-form", url.Values{"csrf": {tok}, "form": {"first.last"}}); rec.Code != http.StatusNotFound {
		t.Errorf("a list: %d", rec.Code)
	}

	clearNotices(sender, 0)
	rec := c.postForm("/admin/groups/rdh/address-form", url.Values{"csrf": {tok}, "form": {"first.last"}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/groups/rdh" || form() != "first.last" {
		t.Fatalf("save: %d to %q, form %q", rec.Code, rec.Header().Get("Location"), form())
	}
	page = html.UnescapeString(c.get("/admin/groups/rdh", nil).Body.String())
	if !strings.Contains(page, msgAddressFormSaved) || !strings.Contains(page, `<option value="first.last" selected>`) {
		t.Error("the saved form or the notice is missing")
	}
	mail := noticesAfter(sender, 1)
	if len(mail) != 1 || mail[0].To != "boss@example.com" ||
		mail[0].Subject != fmt.Sprintf(msgAddressFormSubject, "RDH Staff") ||
		!strings.Contains(mail[0].Text, "- "+fmt.Sprintf(msgAddressFormLine, msgAddressFormFirstLast)) {
		t.Fatalf("mail = %+v", mail)
	}

	// Saving the same form again changes nothing, records nothing and emails
	// nobody.
	clearNotices(sender, 0)
	c.postForm("/admin/groups/rdh/address-form", url.Values{"csrf": {tok}, "form": {"first.last"}})
	if mail := noticesAfter(sender, 0); len(mail) != 0 {
		t.Errorf("an unchanged save emailed %+v", mail)
	}

	clearNotices(sender, 0)
	c.postForm("/admin/groups/rdh/address-form", url.Values{"csrf": {tok}, "form": {""}})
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
	if strings.Join(details, ",") != "rdh=,rdh=first.last" {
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
	for _, s := range []string{"first.last", "mary-jane.o'brien", "smithteam", "a.b.c", "john.smith2", "zoë.müller", "a..b", "<b>.x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, local string) {
		if !matchFirstLast(local) {
			return
		}
		r := []rune(strings.TrimRight(local, "0123456789"))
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
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	setForm(t, srv, staffHarnessGroup, "first.last")
	if ok, err := srv.store.SetGroupOrg(context.Background(), staffHarnessGroup, "RDH"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	srv.forgetRoles()
	rd := "https://app.example.com/rosters?week=2"
	rec := newClient(t, srv.Handler()).postForm("/request", url.Values{"email": {"smithteam@example.com"}, "rd": {rd}})
	// Wait for this request's code, which is sent on its own goroutine, so
	// that it cannot arrive during the sign-in below and be taken for that
	// sign-in's code.
	sender.code()
	body := html.UnescapeString(rec.Body.String())
	want := `<p class="sub notice">Some apps at RDH need your firstname.lastname@example.com address. <a href="/login?rd=` + url.QueryEscape(rd) + `"><strong>` +
		msgAddressNoticeLink + `</strong></a> ` + msgAddressNoticeTail + `</p>`
	// The template writes the URL's & as &amp;; unescaping the body above
	// turns it back.
	want = strings.Replace(want, `href="/login`, `href="https://auth.example.com/login`, 1)
	if !strings.Contains(body, want) {
		t.Errorf("the code page lacks\n%s\nin\n%s", want, body)
	}

	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "smithteam@example.com", nil)
	body = html.UnescapeString(c.get("/welcome", nil).Body.String())
	if !strings.Contains(body, "Some apps at RDH need your firstname.lastname@example.com address.") ||
		!strings.Contains(body, `href="https://auth.example.com/login?rd=`+url.QueryEscape("https://app.example.com/")+`"`) {
		t.Errorf("the welcome notice or its link is wrong:\n%s", body)
	}
	// The sign-in page is shown to the signed-in browser, so the link works
	// without signing out first.
	if rec := c.get("/login?rd="+url.QueryEscape("https://app.example.com/"), nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="email"`) {
		t.Errorf("the sign-in page for a signed-in browser: %d", rec.Code)
	}
}

// The per-IP wrong-code limit redraws the code page with the notice.
func TestAddressNoticeOnTheWrongCodeLimitPage(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _ := testServer(t)
	srv.cfg.OTPMaxDailyWrong = 1000 // so the per-IP limit is reached first
	setForm(t, srv, staffHarnessGroup, "first.last")
	c := newClient(t, srv.Handler())
	c.postForm("/request", url.Values{"email": {"smithteam@example.com"}})
	for i := 0; i < 500; i++ {
		rec := c.postForm("/verify-code", url.Values{"code": {"000000"}})
		switch rec.Code {
		case http.StatusTooManyRequests:
			body := html.UnescapeString(rec.Body.String())
			if !strings.Contains(body, "Too many attempts. Please wait and try again.") || !strings.Contains(body, codeNotice("example.com")) {
				t.Errorf("the limit page lacks the notice:\n%s", body)
			}
			return
		case http.StatusUnauthorized:
			if !strings.Contains(rec.Body.String(), `name="code"`) {
				// The code's own cap ended the sign-in: ask again.
				c.postForm("/request", url.Values{"email": {"smithteam@example.com"}})
			}
		default:
			c.postForm("/request", url.Values{"email": {"smithteam@example.com"}})
		}
	}
	t.Fatal("the per-IP wrong-code limit was never reached")
}

// Saving the form or the organisation name through the admin pages shows at
// once on the code page, without waiting for the role data to be read again.
func TestAddressFormSavesClearTheRoleData(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := appsAdmin(t)
	mustDomainGroup(t, srv, "rdh", "rdh.org.example")
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignDomainGroup, Ref: "rdh"})
	srv.forgetRoles()
	if _, body := requestPage(t, srv, "alias@rdh.org.example"); strings.Contains(body, `class="sub notice"`) {
		t.Fatal("a notice before any form is set")
	} // the role data is now cached
	tok := csrfOf(t, c, "/admin/groups/rdh")

	if rec := c.postForm("/admin/groups/rdh/address-form", url.Values{"csrf": {tok}, "form": {"first.last"}}); rec.Code != http.StatusFound {
		t.Fatalf("form save %d", rec.Code)
	}
	if _, body := requestPage(t, srv, "alias@rdh.org.example"); !strings.Contains(body, codeNotice("rdh.org.example")) {
		t.Errorf("the saved form is not shown at once:\n%s", body)
	}

	if rec := c.postForm("/admin/groups/rdh/org", url.Values{"csrf": {tok}, "org": {"<b>RDH</b>"}}); rec.Code != http.StatusFound {
		t.Fatalf("org save %d", rec.Code)
	}
	rec := newClient(t, srv.Handler()).postForm("/request", url.Values{"email": {"alias@rdh.org.example"}})
	if raw := rec.Body.String(); !strings.Contains(raw, "Some apps at &lt;b&gt;RDH&lt;/b&gt; need your") {
		t.Errorf("the saved name is not shown at once, or not escaped:\n%s", raw)
	}
}

// An organisation name loses control and format characters, such as a bidi
// override, which could reorder the sentence it is shown in.
func TestClampOrgDropsFormatCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"RDH\u202e":                    "RDH",
		"\u202eHCR":                    "HCR",
		"R\u200bD\u2066H\u2069":        "RDH",
		"R\u0085DH\tx":                 "RDHx",
		"  Riverdale Builder\u2019s  ": "Riverdale Builder\u2019s",
		"\ufeffMetro Health":           "Metro Health",
	} {
		if got := clampOrg(in); got != want {
			t.Errorf("clampOrg(%q) = %q, want %q", in, got, want)
		}
	}
}
