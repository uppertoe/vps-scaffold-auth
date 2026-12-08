package server

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// A manifest with an app of four roles, one of them a card role, and a
// second app.
const testGiveRoles = "planka\tuser\tUser\tplanka.{$DOMAIN}\n" +
	"planka\towner\tOwner\tplanka.{$DOMAIN}\n" +
	"planka\tadmin\tAdministrator\tplanka.{$DOMAIN}\n" +
	"planka\temergency\tEmergency\tplanka.{$DOMAIN}\n" +
	"@label\tplanka\tPlanka\n" +
	"@card-role\tplanka\temergency\n" +
	"@path\tplanka\t/admin/*\tadmin\n" +
	"@path\tplanka\t/projects/*\towner\n" +
	"@path\tplanka\t/emergency\temergency\n" +
	"@path\tplanka\t*\tuser\n" +
	"@role-note\tplanka\tadmin\tManages every board & every <b>user</b>.\n" +
	"other\tuser\tUser\tother.{$DOMAIN}\n" +
	"@label\tother\tOther app\n" +
	"@path\tother\t*\tuser\n"

// giveServer is a server with that manifest, the RDH network, two
// administrators and a client signed in as the first. example.com is staff
// through the domain group "staff", which holds User in the other app.
// "team" is a list of two staff, "fellows" a list of two staff and one
// address that is not staff, also used by the other app, and "partners" a
// domain group for partner.org that holds no role.
func giveServer(t *testing.T) (*Server, *captureSender, *client) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(testGiveRoles), 0o600); err != nil {
		t.Fatal(err)
	}
	ranges, err := config.ParseNetworkRanges("RDH=10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	srv, sender := testServerNoStaff(t, func(c *config.Config) {
		c.AppRolesFile = path
		c.NetworkRanges = ranges
		c.NetworkNames = config.NetworkNamesAsWritten("RDH=10.0.0.0/8")
		c.AdminEmails = []string{"admin@example.com", "boss@example.com"}
	})
	ctx := context.Background()
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "other", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustDomainGroup(t, srv, "partners", "partner.org")
	for name, members := range map[string][]string{
		"team":    {"amy@example.com", "cal@example.com"},
		"fellows": {"amy@example.com", "bo@example.com", "out@gmail.com"},
	} {
		if err := srv.store.CreateGroupOfKind(ctx, name, strings.ToUpper(name[:1])+name[1:], store.GroupKindList); err != nil {
			t.Fatal(err)
		}
		if _, err := srv.store.AddGroupMembers(ctx, name, members); err != nil {
			t.Fatal(err)
		}
	}
	mustAssign(t, srv, store.RoleAssignment{App: "other", Role: "user", Kind: store.AssignList, Ref: "fellows"})
	srv.markGroupsChanged(srv.now())
	srv.forgetRoles()
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	return srv, sender, c
}

// givePage gets a step of the flow and returns its text, unescaped.
func givePage(t *testing.T, c *client, q url.Values) string {
	t.Helper()
	rec := c.get(givePath+"?"+q.Encode(), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d", q.Encode(), rec.Code)
	}
	return html.UnescapeString(rec.Body.String())
}

// giveSave posts Save with the page's form token.
func giveSave(t *testing.T, c *client, form url.Values) *http.Response {
	t.Helper()
	form.Set("csrf", csrfOf(t, c, "/admin/apps/planka"))
	return c.postForm(givePath, form).Result()
}

func assignmentsOf(t *testing.T, srv *Server) map[string]store.RoleAssignment {
	t.Helper()
	as, err := srv.store.ListRoleAssignments(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]store.RoleAssignment{}
	for _, a := range as {
		out[a.App+" "+a.Role+" "+a.Kind+" "+a.Ref] = a
	}
	return out
}

func roleEvents(t *testing.T, srv *Server) []store.AdminEvent {
	t.Helper()
	es, err := srv.store.ListAdminEvents(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AdminEvent
	for _, e := range es {
		if e.Action == store.AdminActionRoleGive || e.Action == store.AdminActionRoleTake {
			out = append(out, e)
		}
	}
	return out
}

func wantIn(t *testing.T, page, what string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(page, w) {
			t.Errorf("%s lacks %q", what, w)
		}
	}
}

func wantOut(t *testing.T, page, what string, unwanted ...string) {
	t.Helper()
	for _, w := range unwanted {
		if strings.Contains(page, w) {
			t.Errorf("%s has %q", what, w)
		}
	}
}

// A person, from the People page: each step in turn, then Save, which
// returns to the person.
func TestGivePersonEndToEnd(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := giveServer(t)
	back := "person:new@partner.org"
	q := url.Values{"person": {"New@Partner.org"}, "back": {back}}
	page := givePage(t, c, q)
	wantIn(t, page, "step 2", msgGiveAppHead, "new@partner.org", fmt.Sprintf(msgGiveWhoPersonTier, "a guest"), msgGiveChooseApp, "Step 2 of 4")
	wantIn(t, page, "step 2's apps", `href="/admin/give?app=planka&back=person%3Anew%40partner.org&kind=person&ref=new%40partner.org"`)

	q = url.Values{"kind": {"person"}, "ref": {"new@partner.org"}, "app": {"planka"}, "back": {back}}
	page = givePage(t, c, q)
	wantIn(t, page, "the roles", fmt.Sprintf(msgGiveRolesIn, "Planka"), ">User<", ">Owner<", ">Administrator<",
		fmt.Sprintf(msgGiveUserExcept, "Planka", "Administrator or Owner"),
		"new@partner.org will have the Owner role in Planka.", msgGiveNextLong)
	wantOut(t, page, "the roles", "Emergency")
	// The app's own note for a role is shown, escaped; a role without one
	// is shown by its label alone.
	raw := c.get(givePath+"?"+q.Encode(), nil).Body.String()
	wantIn(t, raw, "the admin role's note", "Manages every board &amp; every &lt;b&gt;user&lt;/b&gt;.")
	wantOut(t, raw, "the admin role's note", "<b>user</b>")

	q.Set("role", "owner")
	page = givePage(t, c, q)
	wantIn(t, page, "step 3", msgGiveLongHead, msgGiveNoEnd, msgGiveUntil, "Step 3 of 4")

	day := time.Now().AddDate(0, 2, 0).In(srv.tzloc())
	q.Set("end", "date")
	q.Set("until", day.Format("2006-01-02"))
	page = givePage(t, c, q)
	last := day.Format("2 January 2006")
	wantIn(t, page, "step 4", msgGiveCheckHead, "Step 4 of 4",
		fmt.Sprintf(msgSumPersonUntil, "new@partner.org", "Owner", "Planka", last),
		fmt.Sprintf(msgWarnPersonOutsider, "new@partner.org"), msgGiveSaveNote, msgGiveSave)

	sender.reset()
	res := giveSave(t, c, url.Values{"kind": {"person"}, "ref": {"new@partner.org"}, "app": {"planka"}, "role": {"owner"},
		"end": {"date"}, "until": {day.Format("2006-01-02")}, "back": {back}})
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/admin/people?email=new%40partner.org" {
		t.Fatalf("save = %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	a, ok := assignmentsOf(t, srv)["planka owner person new@partner.org"]
	if !ok || a.How != store.AssignedByAdmin || a.CreatedBy != "admin@example.com" || srv.lastDay(a.Until) != day.Format("2006-01-02") {
		t.Fatalf("assignment = %+v (%v)", a, ok)
	}
	// The person's page shows the app page's notice.
	wantIn(t, c.get("/admin/people?email=new%40partner.org", nil).Body.String(), "the person", adminNotices["roles-saved"])
	if es := roleEvents(t, srv); len(es) != 1 || es[0].Target != "planka:owner" || es[0].Detail != "person new@partner.org until "+last {
		t.Errorf("events = %+v", es)
	}
	mail := noticesAfter(sender, 1)
	if len(mail) != 1 || mail[0].To != "boss@example.com" || mail[0].Subject != "Access to Planka has changed" ||
		!strings.Contains(mail[0].Text, "Owner · Give to · new@partner.org, until "+last) {
		t.Errorf("emails = %+v", mail)
	}
}

// A person with no end date skips nothing; the same person again with an
// end date is told the end changes.
func TestGivePersonNoEnd(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := giveServer(t)
	res := giveSave(t, c, url.Values{"kind": {"person"}, "ref": {"amy@example.com"}, "app": {"planka"}, "role": {"user"}, "end": {"none"}})
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/admin/people?email=amy%40example.com" {
		t.Fatalf("save = %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if a, ok := assignmentsOf(t, srv)["planka user person amy@example.com"]; !ok || !a.Until.IsZero() {
		t.Fatalf("assignment = %+v", a)
	}
	day := time.Now().AddDate(0, 1, 0).In(srv.tzloc())
	page := givePage(t, c, url.Values{"person": {"amy@example.com"}, "app": {"planka"}, "role": {"user"}, "end": {"date"}, "until": {day.Format("2006-01-02")}})
	wantIn(t, page, "a new end", fmt.Sprintf(msgSumPersonNewEnd, "amy@example.com", "User", "Planka", day.Format("2 January 2006")))
	wantOut(t, page, "a staff member", fmt.Sprintf(msgWarnPersonOutsider, "amy@example.com"))
}

// A list: no How long, what changes in numbers, and the return to the list.
func TestGiveListEndToEnd(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := giveServer(t)
	mustAssign(t, srv, store.RoleAssignment{App: "planka", Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com", How: store.AssignedByAdmin})
	q := url.Values{"kind": {"list"}, "ref": {"team"}, "back": {"group:team"}, "app": {"planka"}}
	page := givePage(t, c, q)
	wantIn(t, page, "step 2", "Step 2 of 3", fmt.Sprintf(msgGiveWhoList, 2, "people", "kept by hand"), msgGiveNextCheck,
		fmt.Sprintf(msgGiveAlreadySome1, 2))
	wantOut(t, page, "step 2", msgGiveStepLong)
	q.Set("role", "owner")
	page = givePage(t, c, q)
	wantIn(t, page, "step 3 of 3", "Step 3 of 3", msgGiveCheckHead,
		fmt.Sprintf(msgSumList, 2, "Team", "Owner", "Planka"),
		fmt.Sprintf(msgSumLaterList, "Team"),
		fmt.Sprintf(msgWarnStaffOnlyNew, "Team"))
	res := giveSave(t, c, url.Values{"kind": {"list"}, "ref": {"team"}, "app": {"planka"}, "role": {"owner"}, "back": {"group:team"}})
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/admin/groups/team" {
		t.Fatalf("save = %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if _, ok := assignmentsOf(t, srv)["planka owner list team"]; !ok {
		t.Fatal("the list was not given the role")
	}
	// Once held, the role is not offered to the list again.
	page = givePage(t, c, url.Values{"kind": {"list"}, "ref": {"team"}, "app": {"planka"}})
	wantIn(t, page, "held", fmt.Sprintf(msgGiveHeldAlready, "Team"))
}

// A list that other apps use says so, and how many already have access.
func TestGiveListOtherAppsAndCounts(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, _, c := giveServer(t)
	page := givePage(t, c, url.Values{"kind": {"list"}, "ref": {"fellows"}, "app": {"planka"}, "role": {"user"}})
	wantIn(t, page, "fellows",
		fmt.Sprintf(msgSumList, 3, "Fellows", "User", "Planka"),
		fmt.Sprintf(msgWarnListOtherApps, "Fellows", "Other app"))
}

// Everyone at a domain: what changes, the warning that the domain becomes
// staff, and the return to the app the flow was opened from.
func TestGiveDomainEndToEnd(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := giveServer(t)
	page := givePage(t, c, url.Values{"app": {"planka"}, "back": {"app:planka"}})
	wantIn(t, page, "step 1 from the app", msgGiveWhoHead, `name="app" value="planka"`)
	q := url.Values{"kind": {"domain_group"}, "ref": {"partners"}, "app": {"planka"}, "role": {"user"}, "back": {"app:planka"}}
	page = givePage(t, c, q)
	wantIn(t, page, "step 3 of 3", fmt.Sprintf(msgGiveWhoDomain, "@partner.org"),
		fmt.Sprintf(msgSumDomain, "@partner.org", "User", "Planka"),
		fmt.Sprintf(msgSumDomainAll, "@partner.org"),
		fmt.Sprintf(msgWarnDomainStaff, "@partner.org"))
	q.Del("back")
	res := giveSave(t, c, url.Values{"kind": {"domain_group"}, "ref": {"partners"}, "app": {"planka"}, "role": {"user"}, "back": {"app:planka"}})
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/admin/apps/planka" {
		t.Fatalf("save = %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if _, ok := assignmentsOf(t, srv)["planka user domain_group partners"]; !ok {
		t.Fatal("the domain group was not given the role")
	}
	if !srv.known(context.Background(), "x@partner.org") {
		t.Error("partner.org is not staff once its group holds a role")
	}
}

// Save refuses every change the flow would not offer, whatever its fields
// say, and saves nothing.
func TestGiveRefusals(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := giveServer(t)
	before := len(assignmentsOf(t, srv))
	future := time.Now().AddDate(0, 1, 0).Format("2006-01-02")
	past := time.Now().AddDate(0, 0, -2).Format("2006-01-02")
	sender.reset()
	for _, tc := range []struct {
		name string
		form url.Values
		want string
	}{
		{"a card role", url.Values{"kind": {"person"}, "ref": {"amy@example.com"}, "app": {"planka"}, "role": {"emergency"}, "end": {"none"}}, fmt.Sprintf(msgCardRoleNotGiven, "Emergency")},
		{"a card role for a list", url.Values{"kind": {"list"}, "ref": {"team"}, "app": {"planka"}, "role": {"emergency"}}, fmt.Sprintf(msgCardRoleNotGiven, "Emergency")},
		{"a network, as Administrator", url.Values{"kind": {"network"}, "ref": {"rdh"}, "app": {"planka"}, "role": {"admin"}}, msgGiveNoSuchHolder},
		{"guests, as Owner", url.Values{"kind": {"guests"}, "app": {"planka"}, "role": {"owner"}}, msgGiveNotSaved},
		{"a network, as User", url.Values{"kind": {"network"}, "ref": {"rdh"}, "app": {"planka"}, "role": {"user"}}, msgGiveNoSuchHolder},
		{"a staff-only role for a list with an outsider", url.Values{"kind": {"list"}, "ref": {"fellows"}, "app": {"planka"}, "role": {"owner"}}, fmt.Sprintf(msgGiveListOutsiders, "Fellows")},
		{"a role the app does not declare", url.Values{"kind": {"list"}, "ref": {"team"}, "app": {"planka"}, "role": {"editor"}}, msgGiveNoSuchRole},
		{"an app nobody declares", url.Values{"kind": {"list"}, "ref": {"team"}, "app": {"nope"}, "role": {"user"}}, msgGiveNoSuchApp},
		{"a list that does not exist", url.Values{"kind": {"list"}, "ref": {"ghosts"}, "app": {"planka"}, "role": {"user"}}, msgGiveNoSuchHolder},
		{"a domain group named as a list", url.Values{"kind": {"list"}, "ref": {"partners"}, "app": {"planka"}, "role": {"user"}}, msgGiveNoSuchHolder},
		{"a list named as a domain group", url.Values{"kind": {"domain_group"}, "ref": {"team"}, "app": {"planka"}, "role": {"user"}}, msgGiveNoSuchHolder},
		{"a list with an end date", url.Values{"kind": {"list"}, "ref": {"team"}, "app": {"planka"}, "role": {"user"}, "end": {"date"}, "until": {future}}, msgGiveGroupNoEnd},
		{"an address that is not one", url.Values{"kind": {"person"}, "ref": {"amy"}, "app": {"planka"}, "role": {"user"}, "end": {"none"}}, msgGiveNotAddress},
		{"a past end", url.Values{"kind": {"person"}, "ref": {"amy@example.com"}, "app": {"planka"}, "role": {"user"}, "end": {"date"}, "until": {past}}, msgGivePastDate},
		{"a day that is not one", url.Values{"kind": {"person"}, "ref": {"amy@example.com"}, "app": {"planka"}, "role": {"user"}, "end": {"date"}, "until": {"31/12/2030"}}, msgGiveBadDate},
		{"no How long", url.Values{"kind": {"person"}, "ref": {"amy@example.com"}, "app": {"planka"}, "role": {"user"}}, msgGiveNotSaved},
		{"nothing at all", url.Values{}, msgGiveNotSaved},
	} {
		rec := c.postForm(givePath, withCSRF(t, c, tc.form))
		body := rec.Body.String()
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: save = %d, want 400", tc.name, rec.Code)
		}
		if !strings.Contains(html.UnescapeString(body), tc.want) {
			t.Errorf("%s: the page does not say %q", tc.name, tc.want)
		}
	}
	if n := len(assignmentsOf(t, srv)); n != before {
		t.Errorf("assignments = %d, want %d", n, before)
	}
	if es := roleEvents(t, srv); len(es) != 0 {
		t.Errorf("events = %+v", es)
	}
	if mail := noticesAfter(sender, 0); len(mail) != 0 {
		t.Errorf("emails = %+v", mail)
	}
	// The flow offers none of them: no card role, and Owner disabled for
	// the list with an outsider, with the reason.
	page := givePage(t, c, url.Values{"kind": {"list"}, "ref": {"fellows"}, "app": {"planka"}})
	wantOut(t, page, "fellows' roles", "Emergency", `value="owner"`, `value="admin"`)
	wantIn(t, page, "fellows' roles", `value="user"`, fmt.Sprintf(msgGiveListOutsiders, "Fellows"))
	// A tampered step shows the step it belongs to.
	page = givePage(t, c, url.Values{"kind": {"list"}, "ref": {"fellows"}, "app": {"planka"}, "role": {"emergency"}})
	wantIn(t, page, "a tampered role", msgGiveAppHead, fmt.Sprintf(msgCardRoleNotGiven, "Emergency"))
}

func withCSRF(t *testing.T, c *client, form url.Values) url.Values {
	t.Helper()
	f := url.Values{}
	for k, v := range form {
		f[k] = v
	}
	f.Set("csrf", csrfOf(t, c, "/admin/apps/planka"))
	return f
}

// Save needs the form token, and the flow is for administrators only.
func TestGiveCSRFAndAdminOnly(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := giveServer(t)
	form := url.Values{"kind": {"list"}, "ref": {"team"}, "app": {"planka"}, "role": {"user"}}
	if rec := c.postForm(givePath, form); rec.Code != http.StatusForbidden {
		t.Errorf("save without the token = %d", rec.Code)
	}
	if _, ok := assignmentsOf(t, srv)["planka user list team"]; ok {
		t.Error("saved without the token")
	}
	staff := newClient(t, srv.Handler())
	loginAs(t, staff, sender, "amy@example.com", nil)
	for _, rec := range []*http.Response{
		staff.get(givePath+"?"+form.Encode(), nil).Result(),
		staff.postForm(givePath, form).Result(),
		newClient(t, srv.Handler()).get(givePath, nil).Result(),
	} {
		if rec.StatusCode != http.StatusFound || strings.HasPrefix(rec.Header.Get("Location"), givePath) {
			t.Errorf("a non-administrator got %d %s", rec.StatusCode, rec.Header.Get("Location"))
		}
	}
	if _, ok := assignmentsOf(t, srv)["planka user list team"]; ok {
		t.Error("a non-administrator saved")
	}
}

// Walking every step, Check included, changes nothing.
func TestGiveNoChangeBeforeSave(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := giveServer(t)
	before := assignmentsOf(t, srv)
	sender.reset()
	future := time.Now().AddDate(0, 1, 0).Format("2006-01-02")
	for _, q := range []url.Values{
		{},
		{"person": {"new@example.com"}},
		{"person": {"new@example.com"}, "app": {"planka"}},
		{"person": {"new@example.com"}, "app": {"planka"}, "role": {"admin"}},
		{"person": {"new@example.com"}, "app": {"planka"}, "role": {"admin"}, "end": {"date"}, "until": {future}},
		{"kind": {"list"}, "ref": {"team"}, "app": {"planka"}, "role": {"admin"}},
		{"kind": {"domain_group"}, "ref": {"partners"}, "app": {"planka"}, "role": {"admin"}},
		{"kind": {"domain_group"}, "ref": {"partners"}, "app": {"planka"}, "role": {"admin"}, "step": {"1"}},
	} {
		givePage(t, c, q)
	}
	if after := assignmentsOf(t, srv); len(after) != len(before) {
		t.Errorf("assignments changed: %v", after)
	}
	if es := roleEvents(t, srv); len(es) != 0 {
		t.Errorf("events = %+v", es)
	}
	if mail := noticesAfter(sender, 0); len(mail) != 0 {
		t.Errorf("emails = %+v", mail)
	}
	if srv.known(context.Background(), "x@partner.org") {
		t.Error("partner.org became staff before Save")
	}
}

// The flow's Save records and emails a change exactly as the app page's
// Save does.
func TestGiveMatchesAppPageSave(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := giveServer(t)
	day := time.Now().AddDate(0, 3, 0).In(srv.tzloc()).Format("2006-01-02")

	// The app page: review, then save.
	page := reviewOf(t, c, "planka", url.Values{"pa.owner": {"one@partner.org"}, "pu.owner": {day}})
	sender.reset()
	rec := c.postForm("/admin/apps/planka/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/planka")}, "c": changeValues(page)})
	if rec.Code != http.StatusFound {
		t.Fatalf("app page save = %d", rec.Code)
	}
	appMail := noticesAfter(sender, 1)

	// The flow.
	res := giveSave(t, c, url.Values{"kind": {"person"}, "ref": {"two@partner.org"}, "app": {"planka"}, "role": {"owner"}, "end": {"date"}, "until": {day}})
	if res.StatusCode != http.StatusFound {
		t.Fatalf("flow save = %d", res.StatusCode)
	}
	flowMail := noticesAfter(sender, len(appMail)+1)[len(appMail):]

	as := assignmentsOf(t, srv)
	one, two := as["planka owner person one@partner.org"], as["planka owner person two@partner.org"]
	if one.Until != two.Until || one.How != two.How || one.CreatedBy != two.CreatedBy {
		t.Errorf("assignments differ:\n%+v\n%+v", one, two)
	}
	es := roleEvents(t, srv) // newest first
	if len(es) != 2 {
		t.Fatalf("events = %+v", es)
	}
	same := func(e store.AdminEvent) string {
		return e.Actor + "|" + e.Action + "|" + e.Target + "|" + strings.Replace(strings.Replace(e.Detail, "one@", "X@", 1), "two@", "X@", 1) + "|" + e.ClientIP
	}
	if same(es[0]) != same(es[1]) {
		t.Errorf("events differ:\n%+v\n%+v", es[1], es[0])
	}
	if len(appMail) != 1 || len(flowMail) != 1 {
		t.Fatalf("emails = %+v then %+v", appMail, flowMail)
	}
	if appMail[0].To != flowMail[0].To || appMail[0].Subject != flowMail[0].Subject ||
		strings.Replace(appMail[0].Text, "one@", "X@", 1) != strings.Replace(flowMail[0].Text, "two@", "X@", 1) {
		t.Errorf("emails differ:\n%+v\n%+v", appMail[0], flowMail[0])
	}
}

// Every way into the flow names what it knows, and lands on the right step.
func TestGiveEntryPoints(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, _, c := giveServer(t)
	for _, tc := range []struct {
		page, href, step string
	}{
		{"/admin/", `href="/admin/give"`, msgGiveWhoHead},
		{"/admin/people?email=amy%40example.com", `href="/admin/give?back=person%3Aamy%40example.com&amp;person=amy%40example.com"`, msgGiveAppHead},
		{"/admin/people?email=amy%40example.com", `href="/admin/give?app=planka&amp;back=person%3Aamy%40example.com&amp;person=amy%40example.com"`, fmt.Sprintf(msgGiveRolesIn, "Planka")},
		{"/admin/apps/planka", `href="/admin/give?app=planka&amp;back=app%3Aplanka"`, msgGiveWhoHead},
		{"/admin/groups/team", `href="/admin/give?back=group%3Ateam&amp;kind=list&amp;ref=team"`, msgGiveAppHead},
		{"/admin/groups/partners", `href="/admin/give?back=group%3Apartners&amp;kind=domain_group&amp;ref=partners"`, msgGiveAppHead},
	} {
		page := c.get(tc.page, nil).Body.String()
		if !strings.Contains(page, tc.href) {
			t.Errorf("%s lacks %s", tc.page, tc.href)
			continue
		}
		href := html.UnescapeString(strings.TrimSuffix(strings.TrimPrefix(tc.href, `href="`), `"`))
		rec := c.get(href, nil)
		if rec.Code != http.StatusOK || !strings.Contains(html.UnescapeString(rec.Body.String()), tc.step) {
			t.Errorf("%s = %d, without %q", href, rec.Code, tc.step)
		}
	}
	// The app page keeps its picker and review.
	page := c.get("/admin/apps/planka", nil).Body.String()
	wantIn(t, page, "the app page", `id="roles-form"`, `action="/admin/apps/planka/review"`)
	// Close returns where the flow was opened from; a back value that names
	// nothing real is ignored.
	page = givePage(t, c, url.Values{"kind": {"list"}, "ref": {"team"}, "back": {"group:team"}})
	wantIn(t, page, "close", `class="fl-close" href="/admin/groups/team"`)
	for _, bad := range []string{"person:https://evil.example/", "group:../x", "app://evil", "app:nope", "elsewhere"} {
		page = givePage(t, c, url.Values{"kind": {"list"}, "ref": {"team"}, "back": {bad}})
		wantIn(t, page, "close for "+bad, `class="fl-close" href="/admin/"`)
		res := giveSave(t, c, url.Values{"kind": {"list"}, "ref": {"team"}, "app": {"other"}, "role": {"user"}, "back": {bad}})
		if loc := res.Header.Get("Location"); loc != "/admin/groups/team" {
			t.Errorf("back %q went to %q", bad, loc)
		}
		c.postForm("/admin/apps/other/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/other")}, "c": {"take|user|list|team|0"}})
	}
}

// The app page refuses a role other than User for a list kept by hand that
// has people on it who are not staff, with the guided flow's wording, at
// review and again at save; nothing is saved.
func TestAppPageRefusesStaffOnlyRoleForListWithOutsiders(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := giveServer(t)
	before := len(assignmentsOf(t, srv))
	sender.reset()
	want := fmt.Sprintf(msgGiveListOutsiders, "Fellows")
	form := url.Values{"roles": {"owner"}, "r.owner": {holderID(store.AssignList, "fellows")}, "csrf": {csrfOf(t, c, "/admin/apps/planka")}}
	rec := c.postForm("/admin/apps/planka/review", form)
	if rec.Code != http.StatusBadRequest || !strings.Contains(html.UnescapeString(rec.Body.String()), want) {
		t.Errorf("review = %d, without %q", rec.Code, want)
	}
	// A forged save is refused by the same test.
	rec = c.postForm("/admin/apps/planka/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/planka")}, "c": {"give|owner|list|fellows|0"}})
	if rec.Code == http.StatusFound {
		t.Error("the forged save went through")
	}
	if n := len(assignmentsOf(t, srv)); n != before {
		t.Errorf("assignments = %d, want %d", n, before)
	}
	if es := roleEvents(t, srv); len(es) != 0 {
		t.Errorf("events = %+v", es)
	}
	if mail := noticesAfter(sender, 0); len(mail) != 0 {
		t.Errorf("emails = %+v", mail)
	}
	// The list of staff alone can be given the role.
	page := reviewOf(t, c, "planka", url.Values{"roles": {"owner"}, "r.owner": {holderID(store.AssignList, "team")}})
	wantOut(t, page, "team's review", want)
}

// A list a feed fills is warned of, not refused, on the app page as in the
// guided flow.
func TestAppPageWarnsOfFeedListWithOutsiders(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := giveServer(t)
	srv.feeds.feeds["fellows"] = config.GroupFeed{Group: "fellows", URL: "https://feed.invalid/", Token: testFeedToken}
	srv.forgetRoles()
	want := fmt.Sprintf(msgWarnFeedOutsiders, "Fellows")
	page := reviewOf(t, c, "planka", url.Values{"roles": {"owner"}, "r.owner": {holderID(store.AssignList, "fellows")}})
	wantIn(t, page, "the feed list's review", want)
	if strings.Count(page, want) != 1 {
		t.Errorf("the warning is shown %d times", strings.Count(page, want))
	}
	flow := givePage(t, c, url.Values{"kind": {"list"}, "ref": {"fellows"}, "app": {"planka"}, "role": {"owner"}})
	wantIn(t, flow, "the flow's Check", want)
	if strings.Count(flow, want) != 1 {
		t.Errorf("the flow shows the warning %d times", strings.Count(flow, want))
	}
}

// A change that changes nothing, a role the person already holds with the
// same end, is said so on Check, without Save; a Save sent anyway is
// refused, with nothing written, logged or sent. A different end can be
// saved.
func TestGiveNothingToChange(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := giveServer(t)
	day := time.Now().AddDate(0, 2, 0).In(srv.tzloc()).Format("2006-01-02")
	ch, msg := srv.personChange(srv.appRoles.Apps["planka"], "owner", "amy@example.com", day)
	if msg != "" {
		t.Fatal(msg)
	}
	ch.A.CreatedBy = "admin@example.com"
	mustAssign(t, srv, ch.A)
	mustAssign(t, srv, store.RoleAssignment{App: "planka", Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com", How: store.AssignedByAdmin, CreatedBy: "admin@example.com"})
	srv.forgetRoles()
	sender.reset()
	for _, q := range []url.Values{
		{"kind": {"person"}, "ref": {"amy@example.com"}, "app": {"planka"}, "role": {"owner"}, "end": {"date"}, "until": {day}},
		{"kind": {"person"}, "ref": {"amy@example.com"}, "app": {"planka"}, "role": {"user"}, "end": {"none"}},
	} {
		page := givePage(t, c, q)
		wantIn(t, page, "Check", msgGiveCheckHead, "so there is nothing to save.")
		wantOut(t, page, "Check", msgGiveSave, msgGiveSaveNote, msgGiveWarningsHead)
		res := giveSave(t, c, q)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: save = %d, want 400", q.Get("role"), res.StatusCode)
		}
	}
	if es := roleEvents(t, srv); len(es) != 0 {
		t.Errorf("events = %+v", es)
	}
	if mail := noticesAfter(sender, 0); len(mail) != 0 {
		t.Errorf("emails = %+v", mail)
	}
	// A new end is a change.
	q := url.Values{"kind": {"person"}, "ref": {"amy@example.com"}, "app": {"planka"}, "role": {"owner"}, "end": {"none"}}
	wantIn(t, givePage(t, c, q), "Check with a new end", msgGiveSave)
	if res := giveSave(t, c, q); res.StatusCode != http.StatusFound {
		t.Errorf("save of a new end = %d", res.StatusCode)
	}
	if es := roleEvents(t, srv); len(es) != 1 {
		t.Errorf("events = %+v", es)
	}
}

// A who or a last day longer than any real one is refused, not cut short:
// cut, it could name a different address or day.
func TestGiveRefusesOverLongInput(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := giveServer(t)
	before := len(assignmentsOf(t, srv))
	// Cut to 254, this is a whole address, "amy@example.aaa…".
	long := "amy@example." + strings.Repeat("a", 250)
	if !plainAddress(clampRunes(long, giveRefMax)) {
		t.Fatal("the long address, cut short, is not a whole address")
	}
	future := time.Now().AddDate(0, 1, 0).In(srv.tzloc()).Format("2006-01-02")
	for _, tc := range []struct {
		name string
		form url.Values
		want string
	}{
		{"a long address", url.Values{"kind": {"person"}, "ref": {long}, "app": {"planka"}, "role": {"user"}, "end": {"none"}}, msgGiveNotAddress},
		{"a long address by person=", url.Values{"person": {long}, "app": {"planka"}, "role": {"user"}, "end": {"none"}}, msgGiveNotAddress},
		{"a long list name", url.Values{"kind": {"list"}, "ref": {strings.Repeat("t", 300)}, "app": {"planka"}, "role": {"user"}}, msgGiveNoSuchHolder},
		{"a long day", url.Values{"kind": {"person"}, "ref": {"amy@example.com"}, "app": {"planka"}, "role": {"user"}, "end": {"date"}, "until": {future + "T00:00:00Z"}}, msgGiveBadDate},
		{"a long day for a list", url.Values{"kind": {"list"}, "ref": {"team"}, "app": {"planka"}, "role": {"user"}, "until": {future + "xxxxxxxx"}}, msgGiveGroupNoEnd},
	} {
		rec := c.postForm(givePath, withCSRF(t, c, tc.form))
		if rec.Code != http.StatusBadRequest || !strings.Contains(html.UnescapeString(rec.Body.String()), tc.want) {
			t.Errorf("%s: save = %d, without %q", tc.name, rec.Code, tc.want)
		}
		if p := givePage(t, c, tc.form); tc.want != msgGiveGroupNoEnd && !strings.Contains(p, tc.want) {
			t.Errorf("%s: the step does not say %q", tc.name, tc.want)
		}
	}
	if n := len(assignmentsOf(t, srv)); n != before {
		t.Errorf("assignments = %d, want %d", n, before)
	}
	if got := readGiveInput(url.Values{"kind": {"person"}, "ref": {long}}); got.Ref != "" || !got.refLong {
		t.Errorf("readGiveInput kept a long address: %+v", got)
	}
}

// A forged give to a part address on the app page's save is refused by
// giveRefusal's whole-address test: nothing is saved, logged or sent.
func TestAppPageSaveRefusesForgedPartAddress(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := giveServer(t)
	before := len(assignmentsOf(t, srv))
	sender.reset()
	for _, v := range []string{"give|user|person|x@y|0", "give|user|person|amy|0", "give|user|person||0"} {
		rec := c.postForm("/admin/apps/planka/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/planka")}, "c": {v}})
		if rec.Code == http.StatusFound {
			t.Errorf("%s: saved", v)
		}
	}
	if n := len(assignmentsOf(t, srv)); n != before {
		t.Errorf("assignments = %d, want %d", n, before)
	}
	if es := roleEvents(t, srv); len(es) != 0 {
		t.Errorf("events = %+v", es)
	}
	if mail := noticesAfter(sender, 0); len(mail) != 0 {
		t.Errorf("emails = %+v", mail)
	}
}

// failingMembers is a store whose list lookup fails.
type failingMembers struct{ store.Store }

func (failingMembers) GroupMembersResolved(context.Context, string) ([]string, bool, error) {
	return nil, false, fmt.Errorf("store unavailable")
}

// The hand-kept-list rule fails closed: when the list's members cannot be
// read, a role other than User is refused.
func TestGiveRefusalFailsClosedOnStoreError(t *testing.T) {
	srv, _, _ := giveServer(t)
	ctx := context.Background()
	w, err := srv.loadRolesWorld(ctx)
	if err != nil {
		t.Fatal(err)
	}
	srv.store = failingMembers{srv.store}
	a := srv.appRoles.Apps["planka"]
	for _, ref := range []string{"team", "fellows"} {
		if msg := srv.giveRefusal(ctx, w, a, store.RoleAssignment{App: "planka", Role: "owner", Kind: store.AssignList, Ref: ref}); msg == "" {
			t.Errorf("%s: a store error let the role through", ref)
		}
	}
	// User needs no lookup, so it is still allowed.
	if msg := srv.giveRefusal(ctx, w, a, store.RoleAssignment{App: "planka", Role: "user", Kind: store.AssignList, Ref: "team"}); msg != "" {
		t.Errorf("User for a list = %q", msg)
	}
}

// A list that is already staff only does not count its outsiders as
// members, so another role other than User can be given to it.
func TestGiveRefusalAllowsAStaffOnlyListWithOutsiders(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := giveServer(t)
	ctx := context.Background()
	mustAssign(t, srv, store.RoleAssignment{App: "planka", Role: "admin", Kind: store.AssignList, Ref: "fellows"})
	srv.forgetRoles()
	w, err := srv.loadRolesWorld(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if so, n, err := srv.listOutsiders(ctx, w, "fellows"); err != nil || !so || n == 0 {
		t.Fatalf("fellows: staff only %v, outsiders %d, %v", so, n, err)
	}
	if msg := srv.giveRefusal(ctx, w, srv.appRoles.Apps["planka"], store.RoleAssignment{App: "planka", Role: "owner", Kind: store.AssignList, Ref: "fellows"}); msg != "" {
		t.Errorf("a staff-only list with an outsider was refused: %q", msg)
	}
	page := reviewOf(t, c, "planka", url.Values{"roles": {"owner", "admin"}, "r.owner": {holderID(store.AssignList, "fellows")}, "r.admin": {holderID(store.AssignList, "fellows")}})
	wantOut(t, page, "the review", fmt.Sprintf(msgGiveListOutsiders, "Fellows"))
}

// The flow's role list reads a list's members once, however many roles it
// shows.
func TestGiveRoleListReadsTheListOnce(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := giveServer(t)
	counting := &countingMembers{Store: srv.store}
	srv.store = counting
	givePage(t, c, url.Values{"kind": {"list"}, "ref": {"fellows"}, "app": {"planka"}})
	// One read for the audience, one for the refusals of every role.
	if counting.n > 2 {
		t.Errorf("the role list read the list %d times", counting.n)
	}
}

type countingMembers struct {
	store.Store
	n int
}

func (c *countingMembers) GroupMembersResolved(ctx context.Context, g string) ([]string, bool, error) {
	c.n++
	return c.Store.GroupMembersResolved(ctx, g)
}
