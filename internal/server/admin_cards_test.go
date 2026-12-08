package server

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/otp"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// A manifest with card pages: Notebook offers two, Caffeine none.
const testCardManifest = "notebook\tuser\tUser\tnotebook.{$DOMAIN}\n" +
	"@label\tnotebook\tNotebook\n" +
	"@path\tnotebook\t*\tuser\n" +
	"@card-page\tnotebook\t/\tNotebook home page\n" +
	"@card-page\tnotebook\t/search\tItem search\n" +
	"caffeine\tuser\tUser\tcaffeine.{$DOMAIN}\n" +
	"caffeine\tadmin\tAdministrator\tcaffeine.{$DOMAIN}\n" +
	"@label\tcaffeine\tCaffeine\n" +
	"@path\tcaffeine\t/admin/*\tadmin\n" +
	"@path\tcaffeine\t*\tuser\n"

// cardsAdmin is a server with card pages in its manifest, a domain group
// "staff" (example.com and mdri.edu.example) holding Notebook, two
// administrators, and a client signed in as the first.
func cardsAdmin(t *testing.T) (*Server, *captureSender, *client) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(testCardManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.AppRolesFile = path
		c.AdminEmails = []string{"admin@example.com", "boss@example.com"}
	})
	mustDomainGroup(t, srv, "staff", "example.com", "mdri.edu.example")
	mustAssign(t, srv, store.RoleAssignment{App: "notebook", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	return srv, sender, c
}

func firstDesign(t *testing.T, srv *Server) store.CardDesign {
	t.Helper()
	ds, err := srv.store.ListCardDesigns(context.Background())
	if err != nil || len(ds) == 0 {
		t.Fatalf("designs %v %v", ds, err)
	}
	return ds[0]
}

// newCard creates a card through the form and returns its id and token.
func newCard(t *testing.T, srv *Server, c *client, label, page string) (int64, string) {
	t.Helper()
	d := firstDesign(t, srv)
	rec := c.postForm("/admin/break", url.Values{"csrf": {csrfOf(t, c, "/admin/break/new")}, "label": {label}, "app": {"notebook"},
		"page.notebook": {page}, "design": {strconv.FormatInt(d.ID, 10)}})
	if rec.Code != http.StatusFound {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body.String())
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(rec.Header().Get("Location"), "/admin/break/"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ := srv.store.GetBreakGlassCode(context.Background(), id)
	token, err := srv.secrets.Open(code.TokenEnc)
	if err != nil {
		t.Fatal(err)
	}
	return id, token
}

// A card opens one of its app's card pages, as the app's user and nothing
// more; any other page, app or role is refused. Creation is audited and
// emailed once to the other administrator.
func TestNewCardOpensOnlyCardPagesAsUser(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := cardsAdmin(t)
	ctx := context.Background()
	d := firstDesign(t, srv)
	base := func() url.Values {
		return url.Values{"csrf": {csrfOf(t, c, "/admin/break/new")}, "label": {"Lab bench 4"}, "design": {strconv.FormatInt(d.ID, 10)}}
	}
	for name, extra := range map[string]url.Values{
		"a path no card page names":  {"app": {"notebook"}, "page.notebook": {"/admin"}},
		"an app with no card pages":  {"app": {"caffeine"}, "page.caffeine": {"/"}},
		"an app not in the manifest": {"app": {"roster"}, "page.roster": {"/"}},
		"a group and no app":         {"group": {"bg_warehouse"}},
		"a new group and no app":     {"group_new": {"warehouse-b"}, "redirect": {"https://notebook.example.com/"}},
		"a group beside an app":      {"group": {"bg_warehouse"}, "app": {"notebook"}, "page.notebook": {"/admin"}},
	} {
		form := base()
		for k, v := range extra {
			form[k] = v
		}
		if rec := c.postForm("/admin/break", form); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: create = %d, want 400", name, rec.Code)
		}
	}
	if codes, _ := srv.store.ListBreakGlassCodes(ctx); len(codes) != 0 {
		t.Fatalf("refused forms stored %+v", codes)
	}

	sender.reset()
	form := base()
	form.Set("app", "notebook")
	form.Set("page.notebook", "/search")
	form.Set("role", "admin") // a card holds the user role whatever the form says
	form.Set("note", "Inside the first-aid cabinet door")
	if rec := c.postForm("/admin/break", form); rec.Code != http.StatusFound {
		t.Fatalf("create = %d", rec.Code)
	}
	codes, _ := srv.store.ListBreakGlassCodes(ctx)
	if len(codes) != 1 {
		t.Fatalf("codes = %+v", codes)
	}
	got := codes[0]
	if got.App != "notebook" || got.Role != store.RoleUser || got.Redirect != "https://notebook.example.com/search" || got.DesignID != d.ID || got.Note != "Inside the first-aid cabinet door" {
		t.Errorf("card = %+v", got)
	}
	events, _ := srv.store.ListAdminEvents(ctx, 10, 0)
	if len(events) == 0 || events[0].Action != store.AdminActionBreakCreate || events[0].Target != "Lab bench 4" {
		t.Errorf("audit = %+v", events)
	}
	mail := mailWithSubject(sender, "A break-glass card has been created for Notebook")
	if len(mail) != 1 || mail[0].To != "boss@example.com" {
		t.Fatalf("emails = %+v", mail)
	}
	// A second card for the same place is refused.
	if rec := c.postForm("/admin/break", form); rec.Code != http.StatusBadRequest || !strings.Contains(html.UnescapeString(rec.Body.String()), "A card for Lab bench 4 already exists.") {
		t.Errorf("duplicate = %d", rec.Code)
	}
}

// Every card page renders, and its drawings are served.
func TestCardPagesRender(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardsAdmin(t)
	id, _ := newCard(t, srv, c, "Assembly Lab 1", "/")
	d := firstDesign(t, srv)
	sid, did := strconv.FormatInt(id, 10), strconv.FormatInt(d.ID, 10)
	pages := map[string][]string{
		"/admin/break":                             {"Break-glass cards", "New card for Notebook", "has never been tested"},
		"/admin/break/new?app=notebook":            {"Page a scan opens", "Item search", "notebook.example.com/search", "One card already", "Create the card"},
		"/admin/break/" + sid:                      {"Opens Notebook for whoever holds it", "Notebook home page", "Download the PDF", "Replace or withdraw the card", "Nobody has scanned this card yet."},
		"/admin/break/" + sid + "?confirm=replace": {"Replace the card for Assembly Lab 1?", "Keep the card"},
		"/admin/break/designs":                     {"Standard", "One card uses it · A6"},
		"/admin/break/designs/" + did:              {"One active card uses this design.", "Saving the design changes the look of one card.", "Easiest to read", "Postcard, 105 × 148 mm"},
		"/admin/break/designs/new":                 {"This design is not saved yet.", "Saving adds the design to the list."},
		"/admin/apps/notebook":                     {"Create a break-glass card for this role", "/admin/break/new?app=notebook"},
	}
	for path, wants := range pages {
		rec := c.get(path, nil)
		body := html.UnescapeString(rec.Body.String())
		if rec.Code != http.StatusOK || strings.Contains(body, "internal error") {
			t.Errorf("%s = %d", path, rec.Code)
			continue
		}
		for _, w := range wants {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q", path, w)
			}
		}
	}
	for _, path := range []string{"/admin/break/" + sid + "/card.svg", "/admin/break/preview.svg?design=" + did + "&label=X&app=Notebook",
		"/admin/break/designs/" + did + "/card.svg", "/admin/break/designs/preview.svg?id=" + did + "&draft=1&size=A4&name=x&steps=One"} {
		rec := c.get(path, nil)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != svgContentType || !strings.HasPrefix(rec.Body.String(), "<svg") {
			t.Errorf("%s = %d %q", path, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
	// Downloading the PDF is recorded on the card's page.
	if rec := c.get("/admin/break/"+sid+"/pdf", nil); rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), "%PDF") {
		t.Fatalf("pdf = %d", rec.Code)
	}
	if code, _, _ := srv.store.GetBreakGlassCode(context.Background(), id); code.PDFAt.IsZero() {
		t.Error("the download was not recorded")
	}
	// The old branding page of one card is gone.
	if rec := c.get("/admin/break/"+sid+"/branding", nil); rec.Code != http.StatusNotFound {
		t.Errorf("old card branding route = %d", rec.Code)
	}
}

// An administrator's scan is a test: it grants nothing and marks the card
// tested. Anyone else's scan grants nothing until Continue is pressed.
func TestAdminScanIsATest(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardsAdmin(t)
	ctx := context.Background()
	id, token := newCard(t, srv, c, "Assembly Lab 1", "/")
	before := sessionOf(t, srv, c)

	rec := c.get("/break/"+token, nil)
	body := html.UnescapeString(rec.Body.String())
	if rec.Code != http.StatusOK || !strings.Contains(body, "The card works") ||
		!strings.Contains(body, "You are signed in as an administrator, so the scan has been recorded as a test and has not given emergency access.") ||
		!strings.Contains(body, "Open the card's page") || strings.Contains(body, `action="/break"`) {
		t.Fatalf("admin scan = %d:\n%s", rec.Code, body)
	}
	if after := sessionOf(t, srv, c); after.Kind != "" || after.Email != before.Email {
		t.Fatalf("the test changed the session: %+v", after)
	}
	code, _, _ := srv.store.GetBreakGlassCode(ctx, id)
	if code.TestedAt.IsZero() {
		t.Error("the card was not marked tested")
	}
	events, _ := srv.store.ListBreakGlassEvents(ctx, id, 10, 0)
	if len(events) != 1 || events[0].Outcome != store.OutcomeTested {
		t.Fatalf("events = %+v", events)
	}

	// Anyone else: the page names the app, and nothing is granted yet.
	anon := newClient(t, srv.Handler())
	rec = anon.get("/break/"+token, nil)
	body = html.UnescapeString(rec.Body.String())
	for _, want := range []string{"This card opens Notebook.", "Each use is recorded, and the administrators are notified.", "Continue to Notebook", `class="band"`} {
		if !strings.Contains(body, want) {
			t.Errorf("scan page lacks %q", want)
		}
	}
	if anon.cookies[session.SessionCookie] != nil {
		t.Fatal("opening the address granted a session")
	}
	if rec := anon.postForm("/break", url.Values{"token": {token}}); rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://notebook.example.com/" {
		t.Fatalf("continue = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if id := sessionOf(t, srv, anon); id.Kind != session.KindBreakGlass {
		t.Fatalf("session = %+v", id)
	}
	// The card's session reaching another app sees which app the card opens.
	rec = anon.get("/denied?rd="+url.QueryEscape("https://caffeine.example.com/"), nil)
	body = html.UnescapeString(rec.Body.String())
	for _, want := range []string{"This card does not open this app", "The card for Assembly Lab 1 opens Notebook only.", "Go to Notebook", "Sign in with your email"} {
		if !strings.Contains(body, want) {
			t.Errorf("wrong-app page lacks %q", want)
		}
	}
}

// A withdrawn or a replaced card says so by name, and offers the
// organisations whose domain groups hold a role in its app.
func TestWithdrawnAndReplacedCardPages(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := cardsAdmin(t)
	ctx := context.Background()
	mustOrg(t, srv, "staff", "RDH")
	id, token := newCard(t, srv, c, "Workshop 2", "/")
	sid := strconv.FormatInt(id, 10)
	sender.reset()
	if rec := c.postForm("/admin/break/"+sid+"/revoke", url.Values{"csrf": {csrfOf(t, c, "/admin/break/"+sid)}}); rec.Code != http.StatusFound {
		t.Fatalf("withdraw = %d", rec.Code)
	}
	if mail := mailWithSubject(sender, "The break-glass card for Workshop 2 has been withdrawn"); len(mail) != 1 || mail[0].To != "boss@example.com" {
		t.Errorf("emails = %+v", mail)
	}
	anon := newClient(t, srv.Handler())
	rec := anon.get("/break/"+token, nil)
	body := html.UnescapeString(rec.Body.String())
	for _, want := range []string{"This card no longer works", "The card for Workshop 2 has been withdrawn.", "If you have an RDH email address, you can sign in with it instead.", ">Sign in</a>"} {
		if !strings.Contains(body, want) {
			t.Errorf("withdrawn page lacks %q:\n%s", want, body)
		}
	}
	if rec.Code != http.StatusNotFound {
		t.Errorf("withdrawn page = %d", rec.Code)
	}

	id2, token2 := newCard(t, srv, c, "Workshop 6", "/")
	sid2 := strconv.FormatInt(id2, 10)
	if rec := c.postForm("/admin/break/"+sid2+"/remint", url.Values{"csrf": {csrfOf(t, c, "/admin/break/"+sid2)}}); rec.Code != http.StatusFound {
		t.Fatalf("replace = %d", rec.Code)
	}
	body = html.UnescapeString(anon.get("/break/"+token2, nil).Body.String())
	if !strings.Contains(body, "The card for Workshop 6 has been replaced.") {
		t.Errorf("replaced page:\n%s", body)
	}
	events, _ := srv.store.ListBreakGlassEvents(ctx, id2, 10, 0)
	if len(events) == 0 || events[0].Outcome != store.OutcomeReplaced {
		t.Errorf("events = %+v", events)
	}
	// An address that never was a card gets the neutral page.
	if rec := anon.get("/break/nothing-here", nil); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), msgCardUnknownTitle) {
		t.Errorf("unknown = %d", rec.Code)
	}
}

// mailWithSubject waits for the notices and returns those with subject.
func mailWithSubject(sender *captureSender, subject string) []email.Message {
	var out []email.Message
	for _, m := range noticesAfter(sender, 1) {
		if m.Subject == subject {
			out = append(out, m)
		}
	}
	return out
}

// A design in use cannot be deleted; an unused one can. Saving a design is
// audited and emailed once.
func TestDesignInUseAndSave(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := cardsAdmin(t)
	ctx := context.Background()
	newCard(t, srv, c, "Workshop 6", "/")
	std := firstDesign(t, srv)
	sid := strconv.FormatInt(std.ID, 10)
	rec := c.postForm("/admin/break/designs/"+sid+"/delete", url.Values{"csrf": {csrfOf(t, c, "/admin/break/designs/"+sid)}})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "because one card uses it") {
		t.Fatalf("delete in use = %d", rec.Code)
	}

	form := url.Values{"csrf": {csrfOf(t, c, "/admin/break/designs/new")}, "name": {"Workshops, light"}, "header": {"#eef2f5"}, "accent": {"#2f6f8f"},
		"bar1": {"#fdb913"}, "bar2": {"#f26c52"}, "bar3": {"#82c341"}, "logo_source": {"none"}, "logo_mode": {"asis"},
		"title": {"Emergency access"}, "steps": {"1. Open the camera.\n2. Tap the link."}, "size": {"A5"}}
	rec = c.postForm("/admin/break/designs", form)
	if rec.Code != http.StatusFound {
		t.Fatalf("create design = %d: %s", rec.Code, rec.Body.String())
	}
	ds, _ := srv.store.ListCardDesigns(ctx)
	if len(ds) != 2 || ds[1].Name != "Workshops, light" || ds[1].Size != "A5" || ds[1].Steps != "Open the camera.\nTap the link." || ds[1].Stripe {
		t.Fatalf("designs = %+v", ds)
	}
	// The name is unique.
	if rec := c.postForm("/admin/break/designs", form); rec.Code != http.StatusConflict {
		t.Errorf("same name = %d", rec.Code)
	}

	sender.reset()
	save := url.Values{"csrf": {csrfOf(t, c, "/admin/break/designs/"+sid)}, "name": {std.Name}, "header": {std.Header}, "header_hex": {"#9b1c1c"}, "header_was": {std.Header},
		"accent": {std.Accent}, "bar1": {std.Bar1}, "bar2": {std.Bar2}, "bar3": {std.Bar3}, "stripe": {"1"}, "logo_source": {"site"},
		"logo_mode": {"white"}, "title": {"Code blue"}, "steps": {std.Steps}, "size": {"A4"}}
	if rec := c.postForm("/admin/break/designs/"+sid+"/save", save); rec.Code != http.StatusFound {
		t.Fatalf("save = %d", rec.Code)
	}
	got, _, _ := srv.store.GetCardDesign(ctx, std.ID)
	if got.Header != "#9b1c1c" || got.Title != "Code blue" || got.Size != "A4" {
		t.Errorf("saved design = %+v", got)
	}
	mail := mailWithSubject(sender, "The card design Standard has changed")
	if len(mail) != 1 || !strings.Contains(mail[0].Text, "one card uses it") {
		t.Fatalf("emails = %+v", mail)
	}
	events, _ := srv.store.ListAdminEvents(ctx, 5, 0)
	if events[0].Action != store.AdminActionDesignSave {
		t.Errorf("audit = %+v", events[0])
	}

	// "Update the preview" saves nothing.
	save.Set("csrf", csrfOf(t, c, "/admin/break/designs/"+sid))
	save.Set("title", "Not saved")
	save.Set("preview", "1")
	if rec := c.postForm("/admin/break/designs/"+sid+"/save", save); rec.Code != http.StatusOK {
		t.Errorf("preview = %d", rec.Code)
	}
	if got, _, _ := srv.store.GetCardDesign(ctx, std.ID); got.Title != "Code blue" {
		t.Error("the preview saved the design")
	}

	unused := strconv.FormatInt(ds[1].ID, 10)
	if rec := c.postForm("/admin/break/designs/"+unused+"/delete", url.Values{"csrf": {csrfOf(t, c, "/admin/break/designs/"+unused)}}); rec.Code != http.StatusFound {
		t.Errorf("delete unused = %d", rec.Code)
	}
}

func mustOrg(t *testing.T, srv *Server, group, org string) {
	t.Helper()
	if ok, err := srv.store.SetGroupOrg(context.Background(), group, org); err != nil || !ok {
		t.Fatalf("set the organisation name of %s: %v %v", group, ok, err)
	}
}

// The withdrawn card's page names the organisations of the domain groups
// that hold a role in the card's app, by the names an administrator gave
// them: once each, in the groups' order, joined as a sentence. A group with
// no name is left out, and with no names the sentence is left out.
func TestWithdrawnCardNamesOrganisations(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardsAdmin(t)
	_, token := newCard(t, srv, c, "Workshop 2", "/")
	if rec := c.postForm("/admin/break/1/revoke", url.Values{"csrf": {csrfOf(t, c, "/admin/break/1")}}); rec.Code != http.StatusFound {
		t.Fatalf("withdraw = %d", rec.Code)
	}
	page := func() string {
		srv.forgetRoles()
		return html.UnescapeString(newClient(t, srv.Handler()).get("/break/"+token, nil).Body.String())
	}
	// No group has a name: no sentence, and no name guessed from a domain.
	if body := page(); strings.Contains(body, "email address, you can sign in") || strings.Contains(body, "EXAMPLE") || strings.Contains(body, "MDRI") {
		t.Errorf("a page with no organisation names:\n%s", body)
	}
	if !strings.Contains(page(), ">Sign in</a>") {
		t.Error("the page lost its Sign in button")
	}

	mustDomainGroup(t, srv, "mdri", "mdri.edu.example")
	mustDomainGroup(t, srv, "metro", "metrohealth.example")
	mustDomainGroup(t, srv, "unnamed", "health.gov.example")
	mustDomainGroup(t, srv, "elsewhere", "elsewhere.org")
	mustDomainGroup(t, srv, "rdh-too", "rdh.org.example")
	for _, g := range []string{"mdri", "metro", "unnamed", "rdh-too"} {
		mustAssign(t, srv, store.RoleAssignment{App: "notebook", Role: "user", Kind: store.AssignDomainGroup, Ref: g})
	}
	mustOrg(t, srv, "staff", "RDH")
	mustOrg(t, srv, "rdh-too", "RDH")
	mustOrg(t, srv, "mdri", "MDRI")
	if body := page(); !strings.Contains(body, "If you have an MDRI or RDH email address, you can sign in with it instead.") {
		t.Errorf("two names:\n%s", body)
	}
	mustOrg(t, srv, "metro", "Metro Health")
	mustOrg(t, srv, "elsewhere", "Elsewhere") // holds no role in the app
	body := page()
	if !strings.Contains(body, "If you have an MDRI, Metro Health or RDH email address, you can sign in with it instead.") {
		t.Errorf("three names:\n%s", body)
	}
	if strings.Contains(body, "Elsewhere") || strings.Contains(body, "HEALTH") {
		t.Errorf("a group outside the app, or a guessed name, is named:\n%s", body)
	}
	for _, g := range []string{"staff", "rdh-too", "mdri", "metro"} {
		mustOrg(t, srv, g, "")
	}
	if body := page(); strings.Contains(body, "you can sign in with it instead") {
		t.Errorf("names cleared, yet:\n%s", body)
	}
}

func TestArticleFor(t *testing.T) {
	for name, want := range map[string]string{"RDH": "an", "MDRI": "an", "Metro Health": "a", "Alder Health": "an", "SES Health": "an", "Pinehill": "a"} {
		if got := articleFor(name); got != want {
			t.Errorf("articleFor(%q) = %q, want %q", name, got, want)
		}
	}
}

// A card made for a group before app roles is listed apart with a note to
// withdraw it, and its page says the card opens nothing. Such a card is left
// out of the cards to test. Once it is withdrawn, it stays listed and the
// note goes.
func TestGroupCardListedForWithdrawal(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardsAdmin(t)
	ctx := context.Background()
	newCard(t, srv, c, "Lab bench 4", "/search")
	token := mintGroupCode(t, srv, "Alex Morgan - Store 3")
	code, _, _ := srv.store.LookupBreakGlassByTokenHash(ctx, otp.Hash(token))
	page := "/admin/break/" + strconv.FormatInt(code.ID, 10)

	body := c.get("/admin/break", nil).Body.String()
	for _, want := range []string{msgLegacyHeading, html.EscapeString(msgLegacyNote), html.EscapeString("Alex Morgan - Store 3")} {
		if !strings.Contains(body, want) {
			t.Errorf("the cards list lacks %q", want)
		}
	}
	if n := strings.Count(body, msgCardUntested); n != 1 {
		t.Error("the cards list asks for a test of a card that opens nothing")
	}
	detail := c.get(page, nil).Body.String()
	if !strings.Contains(detail, "This card opens nothing.") || !strings.Contains(detail, page+"?confirm=withdraw#danger") {
		t.Errorf("the card's page does not say the card opens nothing or offer withdrawal:\n%s", detail)
	}
	if rec := c.postForm(page+"/revoke", url.Values{"csrf": {csrfOf(t, c, page)}}); rec.Code != http.StatusFound {
		t.Fatalf("withdraw = %d", rec.Code)
	}
	body = c.get("/admin/break", nil).Body.String()
	if !strings.Contains(body, msgLegacyHeading) || strings.Contains(body, html.EscapeString(msgLegacyNote)) {
		t.Error("a withdrawn group card is not listed, or the note to withdraw it stays")
	}
}

// A withdrawn card is not replaced, even by a hand-made post: a replacement
// would bring it back with a new code.
func TestRemintRefusesAWithdrawnCard(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := cardsAdmin(t)
	ctx := context.Background()
	id, token := newCard(t, srv, c, "Workshop 3", "/search")
	sid := strconv.FormatInt(id, 10)
	if rec := c.postForm("/admin/break/"+sid+"/revoke", url.Values{"csrf": {csrfOf(t, c, "/admin/break/"+sid)}}); rec.Code != http.StatusFound {
		t.Fatalf("withdraw = %d", rec.Code)
	}
	before, _, _ := srv.store.GetBreakGlassCode(ctx, id)
	sender.reset()
	rec := c.postForm("/admin/break/"+sid+"/remint", url.Values{"csrf": {csrfOf(t, c, "/admin/break/new")}})
	if rec.Code != http.StatusFound {
		t.Fatalf("re-mint = %d", rec.Code)
	}
	after, _, _ := srv.store.GetBreakGlassCode(ctx, id)
	if after.Status != store.BreakGlassRevoked || after.TokenHash != before.TokenHash {
		t.Fatalf("a withdrawn card was re-minted: %+v", after)
	}
	body := html.UnescapeString(c.get("/admin/break/"+sid, nil).Body.String())
	if !strings.Contains(body, adminWarnings["card-remint-refused"]) {
		t.Errorf("no refusal shown")
	}
	events, _ := srv.store.ListAdminEvents(ctx, 10, 0)
	if len(events) > 0 && events[0].Action == store.AdminActionBreakRemint {
		t.Errorf("a refused re-mint was audited: %+v", events[0])
	}
	if len(mailWithSubject(sender, "The break-glass card for Workshop 3 has been replaced")) != 0 {
		t.Error("a refused re-mint was emailed")
	}
	if rec := newClient(t, srv.Handler()).scan(token); rec.Code == http.StatusFound {
		t.Error("the withdrawn card grants again")
	}
}

// A card that opens nothing is offered only Withdraw, and a hand-made post
// to replace it gets the neutral page and changes nothing.
func TestCardThatOpensNothingIsNotReplaced(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := cardsAdmin(t)
	ctx := context.Background()
	token := mintGroupCode(t, srv, "Alex Morgan - Store 3")
	code, _, _ := srv.store.LookupBreakGlassByTokenHash(ctx, otp.Hash(token))
	page := "/admin/break/" + strconv.FormatInt(code.ID, 10)
	for _, q := range []string{"", "?confirm=replace"} {
		body := c.get(page+q, nil).Body.String()
		if strings.Contains(body, "Replace the card") || strings.Contains(body, page+"/remint") {
			t.Errorf("%s offers a replacement", page+q)
		}
		if !strings.Contains(body, page+"?confirm=withdraw#danger") {
			t.Errorf("%s does not offer Withdraw", page+q)
		}
		if !strings.Contains(body, "<h2>Withdraw the card</h2>") || strings.Contains(body, "Replace or withdraw") {
			t.Errorf("%s does not head its panel 'Withdraw the card'", page+q)
		}
	}
	sender.reset()
	rec := c.postForm(page+"/remint", url.Values{"csrf": {csrfOf(t, c, page)}})
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), msgCardUnknownTitle) {
		t.Fatalf("re-mint = %d, want the neutral page", rec.Code)
	}
	if after, _, _ := srv.store.GetBreakGlassCode(ctx, code.ID); after.TokenHash != code.TokenHash || after.Status != store.BreakGlassActive {
		t.Errorf("the card was changed: %+v", after)
	}
	if events, _ := srv.store.ListAdminEvents(ctx, 10, 0); len(events) > 0 && events[0].Action == store.AdminActionBreakRemint {
		t.Errorf("a refused re-mint was audited: %+v", events[0])
	}
	if len(mailWithSubject(sender, "The break-glass card for Alex Morgan - Store 3 has been replaced")) != 0 {
		t.Error("a refused re-mint was emailed")
	}
}
