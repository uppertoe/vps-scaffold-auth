package server

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// homeRow returns the "Waiting on you" row whose title is title, unescaped,
// and fails the test if there is none.
func homeRow(t *testing.T, body, title string) string {
	t.Helper()
	body = html.UnescapeString(body)
	i := strings.Index(body, "<b>"+title+"</b>")
	if i < 0 {
		t.Errorf("Home has no row %q", title)
		return ""
	}
	start := strings.LastIndex(body[:i], `<li class="hm-row`)
	end := strings.Index(body[i:], "</li>")
	if start < 0 || end < 0 {
		t.Errorf("the row %q is not a list item", title)
		return ""
	}
	return body[start : i+end]
}

// homeCount is the number in "Waiting on you", or 0 without one.
func homeCount(body string) int {
	const marker = `<span class="hm-count"><span class="vh">: </span>`
	i := strings.Index(body, marker)
	if i < 0 {
		return 0
	}
	var n int
	fmt.Sscanf(body[i+len(marker):], "%d", &n)
	return n
}

// The name comes from the address: the part before the first dot,
// capitalised, or the whole local part. An initial, or a part with no
// letters, is no name.
func TestHomeGreetingName(t *testing.T) {
	for addr, want := range map[string]string{
		"jane.citizen@example.org": "Jane",
		"admin@example.com":        "Admin",
		"j.chen@rdh.org.example":   "",
		"7.chen@rdh.org.example":   "",
		"42@example.com":           "",
		"jo.chen@rdh.org.example":  "Jo",
		"sam_lee@rdh.org.example":  "Sam_lee",
		".odd@example.com":         ".odd",
		"émile.z@example.fr":       "Émile",
	} {
		if got := greetingName(addr); got != want {
			t.Errorf("greetingName(%q) = %q, want %q", addr, got, want)
		}
	}
	at := func(h int) time.Time { return time.Date(2026, 12, 3, h, 30, 0, 0, time.UTC) }
	for h, want := range map[int]string{
		4: "Evening, Jane.", 5: "Morning, Jane.", 11: "Morning, Jane.", 12: "Afternoon, Jane.",
		17: "Afternoon, Jane.", 18: "Evening, Jane.", 23: "Evening, Jane.",
	} {
		if got := greeting(at(h), "Jane"); got != want {
			t.Errorf("greeting at %d:30 = %q, want %q", h, got, want)
		}
	}
	if got := greeting(at(9), ""); got != "Morning." {
		t.Errorf("greeting without a name = %q", got)
	}
}

// Home greets the administrator by the hour in the display timezone, under
// the date there.
func TestHomeHeaderUsesTheDisplayTimezone(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	loc, err := time.LoadLocation("Australia/Melbourne")
	if err != nil {
		t.Skip("no tzdata")
	}
	srv, sender := testServerWith(t, func(c *config.Config) { c.DisplayTimezone = "Australia/Melbourne" })
	srv.loc = loc
	// 22:30 UTC on 2 December is 9:30 am on 3 December in Melbourne.
	srv.now = func() time.Time { return time.Date(2026, 12, 2, 22, 30, 0, 0, time.UTC) }
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	body := c.get("/admin/", nil).Body.String()
	for _, want := range []string{`<div class="hm-date">Thursday 3 December</div>`, `<h1>Morning, Admin.</h1>`} {
		if !strings.Contains(body, want) {
			t.Errorf("Home lacks %q", want)
		}
	}
}

// Home is for administrators only: someone signed out is sent to sign in,
// and someone signed in without the admin role is told they have no access.
func TestHomeIsAdminOnly(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	anon := newClient(t, srv.Handler())
	if rec := anon.get("/admin/", nil); rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login?") {
		t.Errorf("signed out: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	staff := newClient(t, srv.Handler())
	loginAs(t, staff, sender, "someone@example.com", nil)
	if rec := staff.get("/admin/", nil); rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/denied?") {
		t.Errorf("staff: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := staff.get("/admin/", nil); strings.Contains(rec.Body.String(), msgHomeWaiting) {
		t.Error("staff see Home")
	}
}

// With nothing to do, Home says so and shows no count. The search, the
// four tasks and the apps are there.
func TestHomeNothingWaiting(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	body := html.UnescapeString(c.get("/admin/", nil).Body.String())
	if !strings.Contains(body, msgHomeNothing) || homeCount(body) != 0 || strings.Contains(body, `class="hm-row`) {
		t.Errorf("Home does not show the empty state")
	}
	for _, want := range []string{
		`<form class="sx sx-big" method="get" action="/admin/search" role="search" data-sx>`,
		`<label class="vh" for="home-search">` + msgSearchLabel + `</label>`, `name="q"`, `placeholder="` + msgSearchLabel + `"`,
		`<a class="hm-task give" href="/admin/give">`, `<a class="hm-task check" href="/admin/people">`,
		`<a class="hm-task invite" href="/admin/invitations/new">`, `<a class="hm-task card" href="/admin/break/new">`,
		`<a href="/admin/apps/harness">`, `<a class="hm-all" href="/admin/apps">All apps →</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("Home lacks %q", want)
		}
	}
	// No count tiles, and no health pill: the gateway does not know app health.
	if strings.Contains(body, `class="stat"`) || strings.Contains(body, "answering") {
		t.Error("Home still shows count tiles, or a health pill")
	}
}

// Each attention line about apps, invitations and groups is a row with its
// one action: a link to the place to deal with it, or a form that posts with
// the CSRF token and comes back to Home.
func TestHomeWaitingRowsAndActions(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := appsAdmin(t)
	ctx := context.Background()
	now := srv.now()
	// A leftover role, an app no snippet declares, and a group no app uses.
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "editor", Kind: store.AssignPerson, Ref: "daniel@example.org", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "cms", Role: "user", Kind: store.AssignGuests})
	if err := srv.store.CreateGroup(ctx, "old-group", ""); err != nil {
		t.Fatal(err)
	}
	// An invitation that could not be delivered, and one a week old.
	openInvitation(t, srv, "bounced@metro.example", now.Add(-time.Hour))
	if err := srv.store.MarkInvitationUndelivered(ctx, 1, "h-bounced@metro.example"); err != nil {
		t.Fatal(err)
	}
	openInvitation(t, srv, "k.lee@metro.example", now.Add(-8*24*time.Hour))
	srv.forgetRoles()

	body := c.get("/admin/", nil).Body.String()
	csrf := extractCSRF(t, body)
	hidden := `<input type="hidden" name="csrf" value="` + csrf + `"><input type="hidden" name="back" value="home">`
	for _, tc := range []struct{ title, want string }{
		{fmt.Sprintf(msgWaitClosedTitle, "caffeine"), `<a class="hm-btn" href="/admin/apps/caffeine">Open the app</a>`},
		{fmt.Sprintf(msgWaitLeftoverTitle, "Fellowship enquiries"), `<a class="hm-btn" href="/admin/apps/enquiries">Open the app</a>`},
		{fmt.Sprintf(msgWaitRemovedTitle, "cms"), `<a class="hm-btn" href="/admin/apps/cms">Open the app</a>`},
		{fmt.Sprintf(msgWaitUndeliveredTtl, "bounced@metro.example"), `<form class="hm-act" method="post" action="/admin/invitations/1/resend">` + hidden + `<button type="submit" class="hm-btn ghost">Send again</button></form>`},
		{fmt.Sprintf(msgWaitInviteTitle, "k.lee@metro.example", "Fellowship enquiries"), `<summary class="hm-btn ghost">Resend</summary>`},
		{fmt.Sprintf(msgWaitUnusedTitle, "old-group"), `<a class="hm-btn" href="/admin/groups/old-group">Open the group</a>`},
	} {
		if row := homeRow(t, body, tc.title); !strings.Contains(row, tc.want) {
			t.Errorf("the row %q lacks %q:\n%s", tc.title, tc.want, row)
		}
	}
	// The week-old invitation is resent only after a confirmation that
	// names the address, as on the Invitations page.
	row := homeRow(t, body, fmt.Sprintf(msgWaitInviteTitle, "k.lee@metro.example", "Fellowship enquiries"))
	for _, want := range []string{fmt.Sprintf(msgResendConfirm, "k.lee@metro.example"), `<form method="post" action="/admin/invitations/2/resend">` + hidden + `<button type="submit">` + msgResendButton + `</button>`,
		fmt.Sprintf(msgWaitInviteDetail, srv.longDate(now.Add(-8*24*time.Hour).Add(inviteTTL)))} {
		if !strings.Contains(row, want) {
			t.Errorf("the week-old invitation's row lacks %q", want)
		}
	}
	// Enquiries has no User role holder either.
	if n := homeCount(body); n != 7 {
		t.Errorf("Waiting on you counts %d, want 7", n)
	}
	// Your apps links each app to its page.
	for _, want := range []string{`<a href="/admin/apps/caffeine">`, `<a href="/admin/apps/enquiries">`, `All 2 apps`} {
		if !strings.Contains(body, want) {
			t.Errorf("Your apps lacks %q", want)
		}
	}

	// Without the CSRF token, Resend is refused.
	if rec := c.postForm("/admin/invitations/2/resend", url.Values{"back": {"home"}}); rec.Code != http.StatusForbidden {
		t.Errorf("resend without a token = %d", rec.Code)
	}
	// With it, the invitation is resent and Home comes back, saying so.
	rec := c.postForm("/admin/invitations/2/resend", url.Values{"csrf": {csrf}, "back": {"home"}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/" {
		t.Fatalf("resend = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	after := html.UnescapeString(c.get("/admin/", nil).Body.String())
	if !strings.Contains(after, adminNotices["invite-resent"]) || strings.Contains(after, fmt.Sprintf(msgWaitInviteTitle, "k.lee@metro.example", "Fellowship enquiries")) {
		t.Error("Home does not confirm the resend, or still lists the invitation")
	}
	rec = c.postForm("/admin/invitations/1/resend", url.Values{"csrf": {csrf}, "back": {"home"}})
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/" {
		t.Fatalf("send again = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if v, _, _ := srv.store.GetInvitation(ctx, 1); v.TokenHash == "h-bounced@metro.example" {
		t.Error("Send again did not send the invitation again with a new link")
	}
	// Any other back value, or a from_app that is not an app's name, falls
	// through to Invitations.
	for _, form := range []url.Values{
		{"back": {"Home"}}, {"back": {"https://evil.example/"}}, {"back": {"/admin/"}}, {"back": {"person"}},
		{"from_app": {"../logout"}}, {"from_app": {"Caffeine"}}, {"from_app": {"a/b"}},
	} {
		form.Set("csrf", csrf)
		rec := c.postForm("/admin/invitations/2/resend", form)
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/admin/invitations" {
			t.Errorf("resend with %v = %d %s, want Invitations", form, rec.Code, rec.Header().Get("Location"))
		}
	}
}

// Several invitations a week old are one row, naming the addresses, with
// Open invitations.
func TestHomeGathersWaitingInvitations(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := appsAdmin(t)
	for _, addr := range []string{"a@metro.example", "b@metro.example", "c@metro.example", "d@metro.example", "e@metro.example"} {
		openInvitation(t, srv, addr, srv.now().Add(-8*24*time.Hour))
	}
	body := c.get("/admin/", nil).Body.String()
	row := homeRow(t, body, fmt.Sprintf(msgWaitInvitesTitle, "Five"))
	for _, want := range []string{"The invitations were sent to ", "@metro.example and two others.", `<a class="hm-btn" href="/admin/invitations">Open invitations</a>`} {
		if !strings.Contains(row, want) {
			t.Errorf("the invitations' row lacks %q:\n%s", want, row)
		}
	}
	if strings.Count(body, "has not accepted the invitation") != 0 {
		t.Error("the invitations are also listed one by one")
	}
}

// A card never tested, and a card used three times in 30 days, each open
// the card.
func TestHomeCardRows(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardsAdmin(t)
	quiet, _ := newCard(t, srv, c, "Workshop 4", "/")
	busy, _ := newCard(t, srv, c, "Lab bench 7", "/search")
	ctx := context.Background()
	if err := srv.store.MarkCardTested(ctx, busy, srv.now().Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		srv.store.RecordBreakGlassEvent(ctx, store.BreakGlassEvent{CodeID: busy, Label: "Lab bench 7", ClientIP: "10.1.2.4", Outcome: store.OutcomeGranted, CreatedAt: srv.now().Add(-time.Duration(i) * time.Hour)})
	}
	body := c.get("/admin/", nil).Body.String()
	if row := homeRow(t, body, fmt.Sprintf(msgWaitUntestedTitle, "Workshop 4")); !strings.Contains(row, fmt.Sprintf(`<a class="hm-btn" href="/admin/break/%d">Open the card</a>`, quiet)) || !strings.Contains(row, `class="hm-row bad"`) {
		t.Errorf("the untested card's row: %s", row)
	}
	if row := homeRow(t, body, fmt.Sprintf(msgWaitBusyTitle, "Lab bench 7", "three")); !strings.Contains(row, fmt.Sprintf(`<a class="hm-btn" href="/admin/break/%d">Open the card</a>`, busy)) {
		t.Errorf("the busy card's row: %s", row)
	}
}

// A feed in trouble, and a synced group that still includes another, each
// open the group.
func TestHomeFeedGroupRows(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	var body atomic.Value
	var hits atomic.Int32
	body.Store("500")
	ts := feedEndpoint(t, &body, &hits)
	srv, sender := feedServer(t, ts.URL, "")
	ctx := context.Background()
	if err := srv.store.CreateGroupOfKind(ctx, "rdh-advisers", "RDH advisers", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.CreateGroupOfKind(ctx, "lab", "Lab", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.AddGroupInclude(ctx, "rdh-advisers", "lab"); err != nil {
		t.Fatal(err)
	}
	if st, _ := srv.syncFeed(ctx, "rdh-advisers", "group feed", ""); st.Status != store.GroupSyncFailed {
		t.Fatalf("sync = %+v", st)
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	page := c.get("/admin/", nil).Body.String()
	for _, title := range []string{fmt.Sprintf(msgWaitFeedTitle, "rdh-advisers"), fmt.Sprintf(msgWaitIncludesTitle, "rdh-advisers")} {
		if row := homeRow(t, page, title); !strings.Contains(row, `<a class="hm-btn" href="/admin/groups/rdh-advisers">Open the group</a>`) {
			t.Errorf("the row %q: %s", title, row)
		}
	}
}

// An administrator without two-factor sign-in has a row that opens Admin 2FA.
func TestHomeAdminWithoutTOTPRow(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.TOTPEnabled = true
		c.AdminEmails = []string{"admin@example.com", "boss@example.com"}
	})
	codes := &doorCodes{secret: provisionTOTP(t, srv, "admin@example.com")}
	c := newClient(t, srv.Handler())
	passDoor(t, c, sender, codes, nil)
	body := c.get("/admin/", nil).Body.String()
	if row := homeRow(t, body, fmt.Sprintf(msgWaitTOTPTitle, "boss@example.com")); !strings.Contains(row, `<a class="hm-btn" href="/admin/totp">Open Admin 2FA</a>`) {
		t.Errorf("the administrator's row: %s", row)
	}
	if strings.Contains(body, fmt.Sprintf(msgWaitTOTPTitle, "admin@example.com")) {
		t.Error("Home asks the enrolled administrator to set up two-factor sign-in")
	}
}
