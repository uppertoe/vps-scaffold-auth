package server

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

const day = 24 * time.Hour

// reviewServer is rolesServer with the access review on (180 days, a notice
// 14 days ahead), every email recorded, and the review's clock and the
// server's clock starting at base. It returns base.
func reviewServer(t *testing.T, networks string) (*Server, *captureSender, *mailLog, time.Time) {
	t.Helper()
	srv, sender := rolesServer(t, networks)
	srv.cfg.AccessReviewUnused, srv.cfg.AccessReviewNotice = 180*day, 14*day
	ml := &mailLog{next: sender}
	srv.sender = ml
	// A grant's created_at is the real time it was saved, so the base is a
	// second after now: every grant a test makes is older than the base.
	base := time.Now().Add(time.Second).Truncate(time.Second)
	srv.reviewSince = base
	srv.now = func() time.Time { return base }
	return srv, sender, ml, base
}

// reviewMail returns the messages matching keep. The review sends its emails
// itself, before it returns, so there is nothing to wait for.
func reviewMail(ml *mailLog, keep func(email.Message) bool) []email.Message {
	ml.mu.Lock()
	defer ml.mu.Unlock()
	var out []email.Message
	for _, m := range ml.all {
		if keep(m) {
			out = append(out, m)
		}
	}
	return out
}

// runAt runs the review with the clock at t.
func runAt(srv *Server, t time.Time) {
	srv.now = func() time.Time { return t }
	srv.runAccessReview(context.Background())
}

func unusedNoticesTo(addr string) func(email.Message) bool {
	return func(m email.Message) bool {
		return m.To == addr && strings.HasPrefix(m.Subject, "Your access to ") && strings.Contains(m.Subject, " will be removed on ")
	}
}

func holds(t *testing.T, srv *Server, a store.RoleAssignment) bool {
	t.Helper()
	as, err := srv.store.ListRoleAssignments(context.Background(), a.App)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range as {
		if b.Role == a.Role && b.Kind == a.Kind && b.Ref == a.Ref {
			return true
		}
	}
	return false
}

func personGrant(app, role, who string) store.RoleAssignment {
	return store.RoleAssignment{App: app, Role: role, Kind: store.AssignPerson, Ref: who, How: store.AssignedByAdmin, CreatedBy: "admin@example.com"}
}

// countingStore counts the writes of role use.
type countingStore struct {
	store.Store
	writes atomic.Int32
}

func (c *countingStore) RecordRoleUse(ctx context.Context, email, app string, at time.Time) error {
	c.writes.Add(1)
	return c.Store.RecordRoleUse(ctx, email, app, at)
}

// An admission of a person to an app is recorded at most once a day, and a
// refusal, a card and a network are never recorded.
func TestAdmissionRecordsRoleUseOncePerDay(t *testing.T) {
	srv, sender, _, base := reviewServer(t, "rdh=10.0.0.0/8")
	cs := &countingStore{Store: srv.store}
	srv.roleUse = newRoleUseLog(cs)
	mustAssign(t, srv, personGrant("enquiries", "user", "p@metro.example"))
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "p@metro.example", nil)
	for i := 0; i < 3; i++ {
		if rec := c.get("/verify", roleGuard("enquiries", "")); rec.Code != http.StatusOK {
			t.Fatalf("verify = %d, want 200", rec.Code)
		}
	}
	wantDenied(t, "another app", c.get("/verify", roleGuard("caffeine", "")))
	if n := cs.writes.Load(); n != 1 {
		t.Errorf("writes after three admissions and a refusal = %d, want 1", n)
	}
	last, err := srv.store.LastRoleUse(context.Background(), "p@metro.example", "enquiries")
	if err != nil || !last.Equal(base) {
		t.Errorf("last use = %v, %v; want %v", last, err, base)
	}
	if last, _ := srv.store.LastRoleUse(context.Background(), "p@metro.example", "caffeine"); !last.IsZero() {
		t.Errorf("a refusal was recorded as use: %v", last)
	}
	// The next day is written again.
	srv.now = func() time.Time { return base.Add(day) }
	srv.roleUse.record(context.Background(), "p@metro.example", "enquiries", base.Add(day))
	if n := cs.writes.Load(); n != 2 {
		t.Errorf("writes on the next day = %d, want 2", n)
	}
	// A network admission has no person, and is not recorded.
	srv.now = func() time.Time { return base }
	if rec := newClient(t, srv.Handler()).get("/verify", roleGuard("nd", "")); rec.Code != http.StatusOK {
		t.Fatalf("network = %d, want 200", rec.Code)
	}
	if n := cs.writes.Load(); n != 2 {
		t.Errorf("writes after a network admission = %d, want 2", n)
	}
}

// A card's admission is not a person's, and is not recorded.
func TestCardAdmissionIsNotRoleUse(t *testing.T) {
	srv, _, _, _ := reviewServer(t, "")
	cs := &countingStore{Store: srv.store}
	srv.roleUse = newRoleUseLog(cs)
	srv.now = time.Now
	token := mintCardFor(t, srv, "Lab 1", "bg_lab", "nd")
	c := newClient(t, srv.Handler())
	c.scan(token)
	if rec := c.get("/verify", roleGuard("nd", "")); rec.Code != http.StatusOK {
		t.Fatalf("card = %d, want 200", rec.Code)
	}
	if n := cs.writes.Load(); n != 0 {
		t.Errorf("a card's admission was recorded %d times", n)
	}
}

// A person grant unused for 180 days is noticed 14 days ahead, once, and
// removed on the day, with an audit entry under the access review's name;
// a live session then loses the role at its next request.
func TestUnusedRoleNoticeThenRemoval(t *testing.T) {
	srv, sender, ml, base := reviewServer(t, "")
	g := personGrant("enquiries", "admin", "p@metro.example")
	mustAssign(t, srv, g)

	runAt(srv, base.Add(166*day-time.Second))
	if got := reviewMail(ml, unusedNoticesTo("p@metro.example")); len(got) != 0 {
		t.Fatalf("notice a second before it is due: %+v", got)
	}
	runAt(srv, base.Add(166*day))
	runAt(srv, base.Add(167*day))
	got := reviewMail(ml, unusedNoticesTo("p@metro.example"))
	if len(got) != 1 {
		t.Fatalf("notices = %d, want 1", len(got))
	}
	on := srv.longDate(base.Add(180 * day))
	if got[0].Subject != "Your access to enquiries will be removed on "+on ||
		!strings.Contains(got[0].Text, "We have no record of you using enquiries in the last 166 days, so we will remove your access as Administrator on "+on+".") ||
		!strings.Contains(got[0].Text, "https://enquiries.example.com/") {
		t.Errorf("notice = %+v", got[0])
	}
	// A restart: a new server on the same database sends nothing again.
	again, err := New(srv.cfg, srv.store, ml)
	if err != nil {
		t.Fatal(err)
	}
	again.reviewSince = srv.reviewSince
	runAt(again, base.Add(170*day))
	if got := reviewMail(ml, unusedNoticesTo("p@metro.example")); len(got) != 1 {
		t.Fatalf("notices after a restart = %d, want 1", len(got))
	}

	runAt(srv, base.Add(180*day-time.Second))
	if !holds(t, srv, g) {
		t.Fatal("removed a second before it was due")
	}
	// The person signs in on the day, before the review runs.
	c := newClient(t, srv.Handler())
	srv.now = func() time.Time { return base.Add(180 * day) }
	loginAs(t, c, sender, "p@metro.example", nil)
	runAt(srv, base.Add(180*day))
	if holds(t, srv, g) {
		t.Fatal("not removed on the day")
	}
	if rec := c.get("/verify", roleGuard("enquiries", "")); rec.Code == http.StatusOK {
		t.Errorf("the live session still reaches the app after the removal")
	}
	events, err := srv.store.ListAdminEventsBy(context.Background(), actorAccessReview, base)
	if err != nil || len(events) != 1 {
		t.Fatalf("audit entries = %+v, %v; want 1", events, err)
	}
	if e := events[0]; e.Action != store.AdminActionRoleTake || e.Target != "enquiries:admin" || e.Detail != "person p@metro.example" {
		t.Errorf("audit entry = %+v", e)
	}
	// Nothing more happens: no email at the removal, and no second entry.
	runAt(srv, base.Add(181*day))
	if got := reviewMail(ml, unusedNoticesTo("p@metro.example")); len(got) != 1 {
		t.Errorf("notices after the removal = %d, want 1", len(got))
	}
	if events, _ := srv.store.ListAdminEventsBy(context.Background(), actorAccessReview, base); len(events) != 1 {
		t.Errorf("audit entries after another run = %d, want 1", len(events))
	}
}

// Using the app after the notice resets the clock: the grant stays, and a
// new notice is due 166 days after the use.
func TestUseAfterNoticeResetsTheClock(t *testing.T) {
	srv, sender, ml, base := reviewServer(t, "")
	g := personGrant("enquiries", "user", "p@metro.example")
	mustAssign(t, srv, g)
	runAt(srv, base.Add(166*day))
	if n := len(reviewMail(ml, unusedNoticesTo("p@metro.example"))); n != 1 {
		t.Fatalf("notices = %d, want 1", n)
	}
	// The person opens the app.
	used := base.Add(170 * day)
	srv.now = func() time.Time { return used }
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "p@metro.example", nil)
	if rec := c.get("/verify", roleGuard("enquiries", "")); rec.Code != http.StatusOK {
		t.Fatalf("verify = %d", rec.Code)
	}
	runAt(srv, base.Add(200*day))
	if !holds(t, srv, g) {
		t.Fatal("removed although used after the notice")
	}
	if n := len(reviewMail(ml, unusedNoticesTo("p@metro.example"))); n != 1 {
		t.Fatalf("notices before the new one is due = %d, want 1", n)
	}
	runAt(srv, used.Add(166*day))
	if n := len(reviewMail(ml, unusedNoticesTo("p@metro.example"))); n != 2 {
		t.Fatalf("notices once the new one is due = %d, want 2", n)
	}
	runAt(srv, used.Add(180*day))
	if holds(t, srv, g) {
		t.Error("not removed 180 days after the last use")
	}
}

// A notice always runs its whole lead: a grant first found long past due
// (the gateway was down, or the setting was shortened) is noticed, and
// removed only 14 days later.
func TestRemovalWaitsForTheWholeNotice(t *testing.T) {
	srv, _, ml, base := reviewServer(t, "")
	g := personGrant("enquiries", "user", "p@metro.example")
	mustAssign(t, srv, g)
	runAt(srv, base.Add(250*day))
	if !holds(t, srv, g) {
		t.Fatal("removed without a notice")
	}
	got := reviewMail(ml, unusedNoticesTo("p@metro.example"))
	if len(got) != 1 || !strings.HasSuffix(got[0].Subject, srv.longDate(base.Add(264*day))) {
		t.Fatalf("notice = %+v, want one naming 14 days ahead", got)
	}
	runAt(srv, base.Add(264*day-time.Second))
	if !holds(t, srv, g) {
		t.Fatal("removed before the notice had run 14 days")
	}
	runAt(srv, base.Add(264*day))
	if holds(t, srv, g) {
		t.Error("not removed once the notice had run 14 days")
	}
}

// On the day the feature ships, every grant's clock starts at the upgrade,
// however old the grant: nothing is noticed or removed until 166 and 180
// days after it.
func TestNothingRemovedAtTheUpgrade(t *testing.T) {
	srv, _, ml, base := reviewServer(t, "")
	g := personGrant("enquiries", "user", "old@metro.example")
	mustAssign(t, srv, g)
	// The grant was given 300 days before the upgrade.
	upgrade := base.Add(300 * day)
	srv.reviewSince = upgrade
	runAt(srv, upgrade)
	runAt(srv, upgrade.Add(165*day))
	if !holds(t, srv, g) {
		t.Fatal("an old grant was removed after the upgrade")
	}
	if n := len(reviewMail(ml, unusedNoticesTo("old@metro.example"))); n != 0 {
		t.Fatalf("notices before 166 days after the upgrade = %d, want 0", n)
	}
	runAt(srv, upgrade.Add(166*day))
	if n := len(reviewMail(ml, unusedNoticesTo("old@metro.example"))); n != 1 {
		t.Fatalf("notices 166 days after the upgrade = %d, want 1", n)
	}
	runAt(srv, upgrade.Add(180*day))
	if holds(t, srv, g) {
		t.Error("not removed 180 days after the upgrade")
	}
}

// The upgrade's time is recorded once, at the first start of this release,
// and a later start keeps it.
func TestReviewClockStartsAtTheFirstStart(t *testing.T) {
	srv, _ := rolesServer(t, "")
	first := srv.reviewSince
	if first.IsZero() || time.Since(first) > time.Minute {
		t.Fatalf("reviewSince = %v, want the first start", first)
	}
	again, err := New(srv.cfg, srv.store, newCaptureSender())
	if err != nil {
		t.Fatal(err)
	}
	if !again.reviewSince.Equal(first) {
		t.Errorf("reviewSince after a restart = %v, want %v", again.reviewSince, first)
	}
	// A later start, at any time, keeps the first.
	if got, err := srv.store.FirstRun(context.Background(), accessReviewRelease, first.Add(48*time.Hour)); err != nil || !got.Equal(first) {
		t.Errorf("FirstRun two days later = %v, %v; want %v", got, err, first)
	}
}

// Only a role given to one person is reviewed: a domain group's, a list's,
// a network's, the guests' and a card's are never noticed or removed.
func TestOnlyPersonGrantsAreReviewed(t *testing.T) {
	srv, _, ml, base := reviewServer(t, "rdh=10.0.0.0/8")
	mustDomainGroup(t, srv, "metro", "metro.example")
	if err := srv.store.CreateGroupOfKind(context.Background(), "fellows", "Fellows", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	others := []store.RoleAssignment{
		{App: "enquiries", Role: "admin", Kind: store.AssignDomainGroup, Ref: "metro"},
		{App: "enquiries", Role: "user", Kind: store.AssignList, Ref: "fellows"},
		{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"},
		{App: "caffeine", Role: "user", Kind: store.AssignGuests},
	}
	for _, a := range others {
		mustAssign(t, srv, a)
	}
	srv.now = time.Now
	mintCardFor(t, srv, "Lab 1", "bg_lab", "nd")
	runAt(srv, base.Add(400*day))
	runAt(srv, base.Add(500*day))
	for _, a := range others {
		if !holds(t, srv, a) {
			t.Errorf("%s grant removed", a.Kind)
		}
	}
	if n := len(reviewMail(ml, func(m email.Message) bool { return strings.Contains(m.Subject, " will be removed on ") })); n != 0 {
		t.Errorf("notices = %d, want none", n)
	}
	cards, err := srv.store.ListBreakGlassCodes(context.Background())
	if err != nil || len(cards) != 1 || cards[0].Status != store.BreakGlassActive {
		t.Errorf("cards = %+v, %v; want the one card active", cards, err)
	}
	if events, _ := srv.store.ListAdminEventsBy(context.Background(), actorAccessReview, base); len(events) != 0 {
		t.Errorf("audit entries = %+v, want none", events)
	}
}

// A grant that ends by itself before it would be removed is left to end.
func TestGrantEndingFirstIsLeftToEnd(t *testing.T) {
	srv, _, ml, base := reviewServer(t, "")
	g := personGrant("enquiries", "user", "p@metro.example")
	g.Until = base.Add(175 * day)
	mustAssign(t, srv, g)
	runAt(srv, base.Add(170*day))
	if n := len(reviewMail(ml, unusedNoticesTo("p@metro.example"))); n != 0 {
		t.Errorf("notices for a grant ending first = %d, want 0", n)
	}
}

// With ACCESS_REVIEW_UNUSED off, nothing is noticed or removed, and the
// summary says so.
func TestAccessReviewOff(t *testing.T) {
	srv, _, ml, base := reviewServer(t, "")
	srv.cfg.AccessReviewUnused = 0
	g := personGrant("enquiries", "user", "p@metro.example")
	mustAssign(t, srv, g)
	runAt(srv, base.Add(400*day))
	if !holds(t, srv, g) {
		t.Error("removed with the review off")
	}
	if n := len(reviewMail(ml, unusedNoticesTo("p@metro.example"))); n != 0 {
		t.Errorf("notices with the review off = %d", n)
	}
	sum := reviewMail(ml, func(m email.Message) bool { return strings.HasPrefix(m.Subject, "Access summary") })
	if len(sum) != 1 || !strings.Contains(sum[0].Text, msgSummaryOff) || strings.Contains(sum[0].Text, "will be removed") {
		t.Errorf("summary with the review off = %+v", sum)
	}
}

// The weekly summary goes to every administrator once a week, and lists
// what was removed in the week, what is due, and who holds each role.
func TestAccessSummary(t *testing.T) {
	srv, _, ml, base := reviewServer(t, "")
	srv.cfg.AdminEmails = []string{"admin@example.com", "boss@example.com"}
	mustDomainGroup(t, srv, "metro", "metro.example")
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignDomainGroup, Ref: "metro"})
	gone := personGrant("enquiries", "admin", "gone@metro.example")
	mustAssign(t, srv, gone)
	runAt(srv, base.Add(166*day))
	// Due: a grant given later, noticed in the week of the first removal.
	soon := personGrant("caffeine", "user", "soon@metro.example")
	mustAssign(t, srv, soon)
	if err := srv.store.RecordRoleUse(context.Background(), soon.Ref, soon.App, base.Add(15*day)); err != nil {
		t.Fatal(err)
	}
	runAt(srv, base.Add(181*day))
	if holds(t, srv, gone) {
		t.Fatal("not removed")
	}
	summaries := func() []email.Message {
		return reviewMail(ml, func(m email.Message) bool { return strings.HasPrefix(m.Subject, "Access summary for the week to ") })
	}
	// One summary for each administrator in each of the two weeks.
	got := summaries()
	if len(got) != 4 {
		t.Fatalf("summaries = %d, want 4 (two administrators, two weeks)", len(got))
	}
	last := got[len(got)-1]
	for _, want := range []string{
		"The gateway removed these roles this week, because the people who held them had not used the app for 180 days:\n- gone@metro.example · enquiries · Administrator\n",
		"These roles will be removed on the date shown unless the person uses the app before then:\n- soon@metro.example · caffeine · User · " + srv.longDate(base.Add(195*day)) + "\n",
		"These people and groups hold each app's roles:\n",
		"- enquiries · User · ",
		"- caffeine · User · soon@metro.example\n",
		"Open the Apps page: https://auth.example.com/admin/apps\n",
	} {
		if !strings.Contains(last.Text, want) {
			t.Errorf("summary lacks %q:\n%s", want, last.Text)
		}
	}
	if strings.Contains(last.Text, "gone@metro.example · enquiries · Administrator · ") {
		t.Errorf("the removed grant is listed as due:\n%s", last.Text)
	}
	// Another run in the same week sends nothing.
	runAt(srv, base.Add(181*day+time.Hour))
	if n := len(summaries()); n != 4 {
		t.Errorf("summaries after another run that week = %d, want 4", n)
	}
}

func TestUnusedDue(t *testing.T) {
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if unusedDue(start, start.Add(180*day-time.Second), 180*day) {
		t.Error("due a second early")
	}
	if !unusedDue(start, start.Add(180*day), 180*day) {
		t.Error("not due on the day")
	}
}

// A notice that fails to send is not recorded: the removal waits, and the
// next run sends it again.
func TestFailedNoticeIsSentAgain(t *testing.T) {
	srv, _, ml, base := reviewServer(t, "")
	g := personGrant("enquiries", "user", "p@metro.example")
	mustAssign(t, srv, g)
	ml.mu.Lock()
	ml.fail = "p@metro.example"
	ml.mu.Unlock()
	runAt(srv, base.Add(166*day))
	runAt(srv, base.Add(190*day))
	if !holds(t, srv, g) {
		t.Fatal("removed although no notice reached the person")
	}
	if got, _ := srv.store.ListUnusedNotices(context.Background()); len(got) != 0 {
		t.Fatalf("failed notices recorded: %+v", got)
	}
	ml.mu.Lock()
	ml.fail = ""
	ml.mu.Unlock()
	runAt(srv, base.Add(191*day))
	runAt(srv, base.Add(205*day-time.Second))
	if !holds(t, srv, g) {
		t.Fatal("removed before the delivered notice had run 14 days")
	}
	runAt(srv, base.Add(205*day))
	if holds(t, srv, g) {
		t.Error("not removed 14 days after the delivered notice")
	}
}
