package server

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func adminCSRF(t *testing.T, c *client, page string) string {
	t.Helper()
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(c.get(page, nil).Body.String())
	if m == nil {
		t.Fatalf("no CSRF token on %s", page)
	}
	return m[1]
}

// "Sign out on every device" on the sign-out page ends the person's sessions
// everywhere, and nobody else's; they can sign in again at once.
func TestSignOutEverywhere(t *testing.T) {
	srv, sender := testServer(t)
	phone, laptop, other := newClient(t, srv.Handler()), newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, phone, sender, "amy@example.com", nil)
	loginAs(t, laptop, sender, "amy@example.com", nil)
	loginAs(t, other, sender, "bob@example.com", nil)
	srv.now = func() time.Time { return time.Now().Add(time.Second) }

	if !strings.Contains(phone.get("/logout", nil).Body.String(), `name="everywhere" value="1"`) {
		t.Fatal("the sign-out page does not offer to sign out on every device")
	}
	if rec := phone.postForm("/logout", url.Values{"everywhere": {"1"}}); rec.Code != http.StatusFound {
		t.Fatalf("sign out everywhere = %d", rec.Code)
	}
	if rec := verifyAny(t, srv, laptop); rec.Code != http.StatusFound {
		t.Errorf("the laptop's session survived: %d", rec.Code)
	}
	if rec := verifyAny(t, srv, other); rec.Code != http.StatusOK {
		t.Errorf("another person's session ended: %d", rec.Code)
	}
	srv.now = func() time.Time { return time.Now().Add(2 * time.Second) }
	again := newClient(t, srv.Handler())
	loginAs(t, again, sender, "amy@example.com", nil)
	if rec := verifyAny(t, srv, again); rec.Code != http.StatusOK {
		t.Errorf("signing in again after signing out everywhere = %d", rec.Code)
	}
	events, _ := listAuthEvents(context.Background(), srv.store, "amy@example.com", 20)
	found := false
	for _, e := range events {
		found = found || e.EventType == store.AuthEventSessionsEnd
	}
	if !found {
		t.Error("signing out everywhere was not recorded")
	}
	// A plain sign-out ends only this device.
	srv.now = func() time.Time { return time.Now().Add(3 * time.Second) }
	second := newClient(t, srv.Handler())
	loginAs(t, second, sender, "amy@example.com", nil)
	again.postForm("/logout", url.Values{})
	if rec := verifyAny(t, srv, second); rec.Code != http.StatusOK {
		t.Errorf("a plain sign-out ended another device: %d", rec.Code)
	}
}

// An administrator can sign a person out on every device from the access
// log, and the action is audited. The cutoff survives a restart.
func TestAdminSignsAPersonOutEverywhere(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	user, admin := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, user, sender, "amy@example.com", nil)
	loginAs(t, admin, sender, "admin@example.com", nil)
	srv.now = func() time.Time { return time.Now().Add(time.Second) }

	if strings.Contains(admin.get("/admin/access?email=amy", nil).Body.String(), `action="/admin/sessions/end"`) {
		t.Error("signing out everywhere offered for part of an address")
	}
	csrf := adminCSRF(t, admin, "/admin/access?email=amy%40example.com")
	if rec := admin.postForm("/admin/sessions/end", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}}); rec.Code != http.StatusFound {
		t.Fatalf("end sessions = %d", rec.Code)
	}
	stolen := map[string]*http.Cookie{}
	for k, v := range user.cookies {
		stolen[k] = v
	}
	if rec := verifyAny(t, srv, user); rec.Code != http.StatusFound {
		t.Errorf("amy's session survived: %d", rec.Code)
	}
	if rec := verifyAny(t, srv, admin); rec.Code != http.StatusOK {
		t.Errorf("the administrator's own session ended: %d", rec.Code)
	}
	events, _ := srv.store.ListAdminEvents(context.Background(), 10, 0)
	if len(events) == 0 || events[0].Action != store.AdminActionSessionsEnd || events[0].Target != "amy@example.com" {
		t.Errorf("not audited: %+v", events)
	}
	if rec := admin.postForm("/admin/sessions/end", url.Values{"email": {"bob@example.com"}}); rec.Code == http.StatusFound {
		t.Error("signing someone out everywhere worked without the form token")
	}
	// A new gateway on the same database still refuses the old session.
	restarted, err := New(srv.cfg, srv.store, srv.sender)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = srv.now
	rc := &client{t: t, h: restarted.Handler(), cookies: stolen}
	if rec := verifyAny(t, srv, rc); rec.Code != http.StatusFound {
		t.Errorf("after a restart amy's old session works again: %d", rec.Code)
	}
}

// No session outlives SESSION_MAX_AGE from sign-in, however often it renews.
func TestSessionMaxAge(t *testing.T) {
	srv, sender := testServer(t)
	srv.cfg.SessionMaxAge = 48 * time.Hour
	start := time.Now()
	srv.now = func() time.Time { return start }
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	// Keep the session busy so it renews well before every expiry.
	step := srv.cfg.SessionRenew + time.Minute
	at := start
	for at.Add(step).Before(start.Add(48 * time.Hour)) {
		at = at.Add(step)
		now := at
		srv.now = func() time.Time { return now }
		if rec := verifyAny(t, srv, c); rec.Code != http.StatusOK {
			t.Fatalf("at %s: %d", now.Sub(start), rec.Code)
		}
	}
	// The session is still live (renewed under a minute and a renewal
	// period ago), but it is past its maximum age.
	srv.now = func() time.Time { return start.Add(48*time.Hour + time.Second) }
	if rec := verifyAny(t, srv, c); rec.Code != http.StatusFound {
		t.Fatalf("a session renewed past its maximum age: %d", rec.Code)
	}
}

// Removing someone from a group takes effect at their next request, not at
// their next scheduled renewal.
func TestGroupRemovalTakesEffectAtOnce(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	ctx := context.Background()
	srv.store.CreateGroup(ctx, "team", "")
	addGroupMember(ctx, srv.store, "team", "amy@example.com")
	user, admin := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, user, sender, "amy@example.com", nil)
	loginAs(t, admin, sender, "admin@example.com", nil)
	if rec := user.get("/verify", groupGuard(t, srv, "team")); rec.Code != http.StatusOK {
		t.Fatalf("before removal = %d", rec.Code)
	}
	srv.now = func() time.Time { return time.Now().Add(time.Second) }
	csrf := adminCSRF(t, admin, "/admin/groups/team")
	if rec := admin.postForm("/admin/groups/team/members/delete", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}}); rec.Code != http.StatusFound {
		t.Fatalf("remove member = %d", rec.Code)
	}
	if rec := user.get("/verify", groupGuard(t, srv, "team")); rec.Code == http.StatusOK {
		t.Fatal("a removed member still reaches the group's app")
	}
	if rec := verifyAny(t, srv, user); rec.Code != http.StatusOK {
		t.Errorf("removal from a group ended the whole session: %d", rec.Code)
	}
}

// Revoking or re-minting a break-glass card ends the sessions it granted;
// another card's sessions are unaffected.
func TestRevokingACardEndsItsSessions(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	for _, action := range []string{"revoke", "remint"} {
		t.Run(action, func(t *testing.T) {
			srv, sender := testServer(t)
			ctx := context.Background()
			tokA, tokB := mintCode(t, srv, "Warehouse A", "warehouse_a"), mintCode(t, srv, "Warehouse B", "warehouse_b")
			a, b := newClient(t, srv.Handler()), newClient(t, srv.Handler())
			a.scan(tokA)
			b.scan(tokB)
			if a.get("/verify", groupGuard(t, srv, "warehouse_a")).Code != http.StatusOK || b.get("/verify", groupGuard(t, srv, "warehouse_b")).Code != http.StatusOK {
				t.Fatal("the cards did not grant sessions")
			}
			codes, _ := srv.store.ListBreakGlassCodes(ctx)
			var idA int64
			for _, c := range codes {
				if c.Label == "Warehouse A" {
					idA = c.ID
				}
			}
			srv.now = func() time.Time { return time.Now().Add(time.Second) }
			admin := newClient(t, srv.Handler())
			loginAs(t, admin, sender, "admin@example.com", nil)
			path := "/admin/break/" + strconv.FormatInt(idA, 10)
			if rec := admin.postForm(path+"/"+action, url.Values{"csrf": {adminCSRF(t, admin, path)}}); rec.Code != http.StatusFound {
				t.Fatalf("%s = %d", action, rec.Code)
			}
			if rec := a.get("/verify", groupGuard(t, srv, "warehouse_a")); rec.Code == http.StatusOK {
				t.Errorf("the card's session survived %s", action)
			}
			if rec := b.get("/verify", groupGuard(t, srv, "warehouse_b")); rec.Code != http.StatusOK {
				t.Errorf("another card's session ended: %d", rec.Code)
			}
		})
	}
}

// Replacing or removing an administrator's authenticator ends every session
// it passed; setting up a first one ends nothing.
func TestReplacingAnAuthenticatorEndsSessions(t *testing.T) {
	awayFromPeriodEnd(t)
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	admin, elsewhere := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	loginAs(t, elsewhere, sender, "admin@example.com", nil)
	step := 0
	tick := func() {
		step++
		at := time.Now().Add(time.Duration(step) * time.Second)
		srv.now = func() time.Time { return at }
	}
	// TOTP is off, so every session of the administrator holds the step.
	setUp := func(c *client, current string, at time.Time) {
		t.Helper()
		if rec := startOwn(t, c, current); rec.Code != http.StatusSeeOther {
			t.Fatalf("start = %d", rec.Code)
		}
		page := c.get("/admin/totp", nil).Body.String()
		rec := c.postForm("/admin/totp/own/confirm", url.Values{"csrf": {extractCSRF(t, page)}, "code": {totpNow(t, pendingKey(t, page), at)}})
		if rec.Code != http.StatusFound {
			t.Fatalf("confirm = %d", rec.Code)
		}
	}
	tick()
	// The authenticator codes are checked against the wall clock, not
	// srv.now, so each is made from time.Now(): this one, the step's (one
	// period earlier) and the replacement's current code (one period later)
	// then fall in three different periods. Made from srv.now(), a second
	// ahead, this code shared a period with the later one in the last
	// seconds of a period, and the replay guard refused the later one.
	//
	// The gateway refuses a code of a step at or below the last one it
	// accepted (UseTOTPStep), so the three codes go in step order: the first
	// authenticator's confirmation a period early, the other session's step
	// now, and the replacement's current code a period late.
	setUp(admin, "", time.Now().Add(-30*time.Second))
	if rec := verifyAny(t, srv, elsewhere); rec.Code != http.StatusOK {
		t.Fatalf("a first authenticator ended a session: %d", rec.Code)
	}
	tick()
	// With TOTP on, the other session passes the step with the first
	// authenticator.
	first, _ := storedSecret(t, srv, "admin@example.com")
	srv.cfg.TOTPEnabled = true
	if rec := stepUp(t, elsewhere, totpNow(t, first, time.Now()), ""); rec.Code != http.StatusFound {
		t.Fatalf("the other session's step = %d", rec.Code)
	}
	setUp(admin, totpNow(t, first, time.Now().Add(30*time.Second)), time.Now())
	if rec := verifyAny(t, srv, elsewhere); rec.Code != http.StatusFound {
		t.Fatalf("replacing the secret left a session running: %d", rec.Code)
	}
	tick()
	srv.cfg.TOTPEnabled = false
	other := newClient(t, srv.Handler())
	loginAs(t, other, sender, "admin@example.com", nil)
	tick()
	if rec := other.postForm("/admin/totp/remove", url.Values{"csrf": {adminCSRF(t, other, "/admin/totp")}, "email": {"admin@example.com"}}); rec.Code != http.StatusFound {
		t.Fatalf("remove = %d", rec.Code)
	}
	if rec := verifyAny(t, srv, other); rec.Code != http.StatusFound {
		t.Fatalf("removing the secret left a session running: %d", rec.Code)
	}
}

// When maxMailSends emails are under way, another is not sent rather than
// waiting, and the slot is freed once a send finishes.
func TestMailSendsAreBounded(t *testing.T) {
	srv, _ := testServer(t)
	release := make(chan struct{})
	started := make(chan struct{}, maxMailSends)
	for i := 0; i < maxMailSends; i++ {
		srv.sendMail("held", func(ctx context.Context) error { started <- struct{}{}; <-release; return nil })
	}
	for i := 0; i < maxMailSends; i++ {
		<-started
	}
	ran := make(chan struct{}, 1)
	srv.sendMail("extra", func(ctx context.Context) error { ran <- struct{}{}; return nil })
	select {
	case <-ran:
		t.Fatal("a send started beyond the bound")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for len(srv.mailSlots) > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	srv.sendMail("after", func(ctx context.Context) error { ran <- struct{}{}; return nil })
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("no send started once the others had finished")
	}
}

// A removal from a group is enforced after a restart, and when it falls in the
// same second as the session's groups were worked out.
func TestGroupRemovalSurvivesRestartAndSameSecond(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	for _, tc := range []string{"restart", "same second"} {
		t.Run(tc, func(t *testing.T) {
			srv, sender := testServer(t)
			ctx := context.Background()
			fixed := time.Now()
			srv.now = func() time.Time { return fixed }
			srv.store.CreateGroup(ctx, "team", "")
			addGroupMember(ctx, srv.store, "team", "amy@example.com")
			user, admin := newClient(t, srv.Handler()), newClient(t, srv.Handler())
			loginAs(t, user, sender, "amy@example.com", nil)
			loginAs(t, admin, sender, "admin@example.com", nil)
			if rec := user.get("/verify", groupGuard(t, srv, "team")); rec.Code != http.StatusOK {
				t.Fatalf("before removal = %d", rec.Code)
			}
			if tc == "restart" {
				srv.now = func() time.Time { return fixed.Add(time.Second) }
			}
			csrf := adminCSRF(t, admin, "/admin/groups/team")
			if rec := admin.postForm("/admin/groups/team/members/delete", url.Values{"csrf": {csrf}, "email": {"amy@example.com"}}); rec.Code != http.StatusFound {
				t.Fatalf("remove member = %d", rec.Code)
			}
			h := srv.Handler()
			if tc == "restart" {
				restarted, err := New(srv.cfg, srv.store, srv.sender)
				if err != nil {
					t.Fatal(err)
				}
				restarted.now = srv.now
				h = restarted.Handler()
			}
			rc := &client{t: t, h: h, cookies: user.cookies}
			if rec := rc.get("/verify", groupGuard(t, srv, "team")); rec.Code == http.StatusOK {
				t.Fatal("a removed member still reaches the group's app")
			}
		})
	}
}

// An administrator who ends their own sessions is still named in the audit.
func TestAuditNamesAnAdminWhoEndsTheirOwnSessions(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	provisionTOTP(t, srv, "admin@example.com")
	csrf := adminCSRF(t, admin, "/admin/totp")
	admin.postForm("/admin/totp/remove", url.Values{"csrf": {csrf}, "email": {"admin@example.com"}})
	events, _ := srv.store.ListAdminEvents(context.Background(), 5, 0)
	if len(events) == 0 || events[0].Action != store.AdminActionTOTPRemove || events[0].Actor != "admin@example.com" {
		t.Fatalf("latest audit row = %+v", events)
	}
}

// A security notice is sent even while sign-in codes fill every mail slot.
func TestNoticesHaveTheirOwnSlots(t *testing.T) {
	srv, _ := testServer(t)
	release := make(chan struct{})
	defer close(release)
	for i := 0; i < maxMailSends; i++ {
		srv.sendMail("code", func(ctx context.Context) error { <-release; return nil })
	}
	ran := make(chan struct{}, 1)
	srv.sendNotice("notice", func(ctx context.Context) error { ran <- struct{}{}; return nil })
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("a notice waited behind sign-in codes")
	}
}

// While every mail slot is busy, a code request sends nothing and leaves no
// cooldown, for a permitted address and a decoy alike, so the person can ask
// again as soon as the flood drains. A wrong guess is answered as at any other
// time, so the flood (which only permitted addresses can cause) cannot be
// seen, and through it the allow-list.
func TestCodeRequestDuringAFloodCannotBeSeen(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	// The gateway's clock is held still: HasRecentCode compares whole
	// seconds, so a run that crossed a second boundary between minExpiry and a
	// decoy's own timestamp failed under load (-race), though production
	// compares each request against its own clock.
	start := time.Now()
	srv.now = func() time.Time { return start }
	ctx := context.Background()
	release := make(chan struct{})
	for i := 0; i < maxMailSends; i++ {
		srv.sendMail("held", func(ctx context.Context) error { <-release; return nil })
	}
	c := newClient(t, srv.Handler())
	sender.reset()
	minExpiry := srv.now().Add(srv.cfg.OTPTTL - srv.cfg.OTPResendCooldown)
	for _, addr := range []string{"amy@example.com", "stranger@elsewhere.org"} {
		probe := newClient(t, srv.Handler())
		if rec := probe.postForm("/request", url.Values{"email": {addr}}); rec.Code != http.StatusOK {
			t.Fatalf("request %s = %d", addr, rec.Code)
		}
		if recent, _ := srv.store.HasRecentCode(ctx, addr, minExpiry); recent {
			t.Errorf("the flood left %s waiting out a cooldown", addr)
		}
		if body := probe.postForm("/verify-code", url.Values{"code": {"000000"}}).Body.String(); !strings.Contains(body, "Incorrect code") {
			t.Errorf("a wrong guess for %s during the flood was not answered as incorrect", addr)
		}
	}
	if len(sender.notices) != 0 || sender.code() != "" {
		t.Error("a code was sent during the flood")
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for len(srv.mailSlots) > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	loginAs(t, c, sender, "amy@example.com", nil)
	if rec := verifyAny(t, srv, c); rec.Code != http.StatusOK {
		t.Fatalf("signing in after the flood = %d", rec.Code)
	}
}
