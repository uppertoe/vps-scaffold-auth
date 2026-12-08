package server

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/otp"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// F1: a principal who is no longer permitted (domain de-listed, admin removed)
// must lose access at the next renewal, not have their session silently
// extended. Before the fix, handleVerify kept the stale groups and re-issued
// the cookie, so an actively-used session was renewed forever.
func TestRevokedPrincipalNotRenewed(t *testing.T) {
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)

	if rec := c.get("/verify", anyGuard(t, srv)); rec.Code != http.StatusOK {
		t.Fatalf("initial /verify = %d, want 200", rec.Code)
	}

	// Access is revoked for everyone (the domain group loses its role, no
	// admin override).
	unseedStaff(t, srv)
	srv.policy = authz.NewPolicy(nil)
	// Push the clock past the renew threshold so /verify hits the renew path.
	srv.now = func() time.Time { return time.Now().Add(45 * time.Minute) }

	rec := c.get("/verify", anyGuard(t, srv))
	if rec.Code == http.StatusOK {
		t.Fatal("revoked principal still granted at renewal (access-revocation bypass)")
	}
	if ck := c.cookies[session.SessionCookie]; ck != nil {
		t.Errorf("stale session cookie not cleared after revocation: %v", ck)
	}
	// The session itself has ended, not only the cookie.
	if n := liveCount(srv, "user@example.com"); n != 0 {
		t.Errorf("the withdrawn person's session is still live: %d", n)
	}
}

// A demotion (admin -> user) should still work: the user keeps access but loses
// the admin group at renewal.
func TestDemotedAdminLosesAdminGroupAtRenewal(t *testing.T) {
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	if g := groupsAfter(t, srv, c, anyGuard(t, srv)); g != "admin" {
		t.Fatalf("initial groups = %q, want admin", g)
	}

	// admin@example.com is demoted to a plain user (still at a staff domain).
	srv.policy = authz.NewPolicy(nil)
	srv.now = func() time.Time { return time.Now().Add(45 * time.Minute) }

	rec := c.get("/verify", anyGuard(t, srv))
	if rec.Code != http.StatusOK {
		t.Fatalf("demoted-but-allowed user = %d, want 200", rec.Code)
	}
	if g := sessionOf(t, srv, c).Groups; g != "user" {
		t.Errorf("groups after demotion = %q, want user", g)
	}
}

// F2: an admin must not be able to mint a break-glass code whose target group
// is a reserved role. Such a code would grant the admin UI to anyone who scans
// the QR, with no second factor. No card can name a group at all now.
func TestBreakGlassCannotTargetReservedGroup(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	tok := extractCSRF(t, c.get("/admin/break/new", nil).Body.String())

	rec := c.postForm("/admin/break", url.Values{"csrf": {tok}, "label": {"Evil"}, "group": {"admin"}})
	if rec.Code == http.StatusFound {
		t.Fatal("break-glass code targeting group 'admin' was created (privilege-escalation footgun)")
	}
	if codes, _ := srv.store.ListBreakGlassCodes(context.Background()); len(codes) != 0 {
		t.Errorf("reserved-group code should not have been stored, got %+v", codes)
	}
}

// F2: a DB group must not be named after a reserved role either; a member of a
// group literally named "admin" would otherwise get admin via Remote-Groups.
func TestReservedGroupNameRejected(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	tok := extractCSRF(t, c.get("/admin/groups/new", nil).Body.String())

	c.postForm("/admin/groups", url.Values{"csrf": {tok}, "name": {"admin"}, "label": {"x"}})
	groups, _ := srv.store.ListGroups(context.Background())
	for _, g := range groups {
		if g.Name == authz.RoleAdmin {
			t.Fatal("a DB group named 'admin' was created (would confer admin via Remote-Groups)")
		}
	}
}

// F2: IsReservedGroup only matches whole names, so a separator-bearing name like
// "x,admin" sails past it — but when baked into Remote-Groups (comma-joined) it
// would inject a standalone "admin" token. ValidGroupName must reject it at
// group creation, and a card cannot name a group at all.
func TestGroupNameWithSeparatorRejected(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServerNoStaff(t, nil)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)

	tok := extractCSRF(t, c.get("/admin/groups/new", nil).Body.String())
	c.postForm("/admin/groups", url.Values{"csrf": {tok}, "name": {"x,admin"}, "label": {"x"}})
	if groups, _ := srv.store.ListGroups(context.Background()); len(groups) != 0 {
		t.Fatalf("a group with a comma in its name was created: %+v (would smuggle 'admin' into Remote-Groups)", groups)
	}

	tok = extractCSRF(t, c.get("/admin/break/new", nil).Body.String())
	c.postForm("/admin/break", url.Values{"csrf": {tok}, "label": {"Evil"}, "group": {"lab,admin"}})
	if codes, _ := srv.store.ListBreakGlassCodes(context.Background()); len(codes) != 0 {
		t.Fatalf("a break-glass code targeting 'lab,admin' was created: %+v", codes)
	}
}

// F2 (defense in depth): a card session, even one that carries the group
// "admin" (as a card written directly to the DB once could), must not reach
// the admin UI.
func TestBreakGlassSessionRejectedFromAdminUI(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _ := testServer(t)
	token := mintCode(t, srv, "Sneaky", "warehouse")
	c := newClient(t, srv.Handler())
	if rec := c.scan(token); rec.Code != http.StatusFound {
		t.Fatalf("scan = %d, want 302", rec.Code)
	}
	if rec := c.get("/admin/break", nil); rec.Code == http.StatusOK {
		t.Fatal("break-glass session granted admin UI access (second-factor bypass)")
	}
	code, _, _ := srv.store.LookupBreakGlassByTokenHash(context.Background(), otp.Hash(token))
	old := mintSession(t, srv, session.Identity{Email: "breakglass:Sneaky", Groups: authz.RoleAdmin, Kind: session.KindBreakGlass, Card: code.ID, CardCode: code.TokenHash}, time.Hour)
	if rec := old.get("/admin/break", nil); rec.Code == http.StatusOK {
		t.Fatal("a card session carrying the group admin reached the admin UI")
	}
}

// HSTS is pinned under TLS but omitted in dev (CookieInsecure, plain HTTP), where
// an HSTS pin would make the host unreachable without a certificate.
func TestHSTSHeaderOnlyUnderTLS(t *testing.T) {
	srv, _ := testServer(t) // testServer sets CookieInsecure: true
	c := newClient(t, srv.Handler())
	if h := c.get("/login", nil).Header().Get("Strict-Transport-Security"); h != "" {
		t.Errorf("HSTS set in insecure/dev mode: %q", h)
	}
	srv.cfg.CookieInsecure = false // production: TLS
	if h := c.get("/login", nil).Header().Get("Strict-Transport-Security"); h == "" {
		t.Error("HSTS missing under TLS")
	}
}

// A misconfigured (or admin-set) break-glass TTL above the cap is clamped, so no
// configuration can mint an emergency session longer-lived than the model allows.
// These sessions are never renewed and cannot be revoked once issued.
func TestBreakGlassTTLCapped(t *testing.T) {
	srv, _ := testServer(t)
	srv.cfg.BreakGlassSessionTTL = 100 * time.Hour // above the cap
	if ttl, _, _ := srv.effectiveSettings(context.Background()); ttl != maxBreakGlassTTL {
		t.Errorf("effective break-glass TTL = %s, want clamped to %s", ttl, maxBreakGlassTTL)
	}
}

// A break-glass session reaches only its card's app. It cannot open the
// admin pages or make an admin change, manage passkeys, or hold a role given
// to guests.
func TestBreakGlassSessionCannotActOutsideItsCard(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, _ := pkServer(t, nil)
	ctx := context.Background()
	srv.store.CreateGroup(ctx, "warehouse", "")
	token := mintCode(t, srv, "Warehouse", "warehouse")
	c := newClient(t, srv.Handler())
	if rec := c.scan(token); rec.Code != http.StatusFound {
		t.Fatalf("scan = %d", rec.Code)
	}
	if rec := c.get("/verify", groupGuard(t, srv, "warehouse")); rec.Code != http.StatusOK {
		t.Fatalf("the card's own app = %d", rec.Code)
	}
	if rec := c.get("/verify", anyGuard(t, srv)); rec.Code == http.StatusOK {
		t.Error("a role held by guests admitted a break-glass session")
	}
	for _, page := range []string{"/admin/", "/admin/groups", "/admin/groups/warehouse", "/admin/access", "/admin/app-feeds", "/admin/break", "/admin/totp", "/admin/settings", "/passkeys", "/passkeys/confirm"} {
		if rec := c.get(page, phone); rec.Code == http.StatusOK {
			t.Errorf("a break-glass session opened %s", page)
		}
	}
	for path, form := range map[string]url.Values{
		"/admin/groups/warehouse/members": {"emails": {"intruder@example.com"}},
		"/admin/groups":                   {"name": {"made-by-card"}},
		"/admin/sessions/end":             {"email": {"admin@example.com"}},
		"/passkeys/register":              {"id": {"x"}},
	} {
		c.postWith(path, form, phone)
	}
	if members, _ := srv.store.ListGroupMembers(ctx, "warehouse"); len(members) != 0 {
		t.Errorf("a break-glass session changed membership: %v", members)
	}
	if groups, _ := srv.store.ListGroups(ctx); len(groups) != 2 { // warehouse and the harness's staff group
		t.Errorf("a break-glass session created a group: %+v", groups)
	}
	if keys, _ := srv.store.ListPasskeys(ctx, "breakglass:Warehouse"); len(keys) != 0 {
		t.Error("a break-glass session added a passkey")
	}
}

// A domain group's last role taken away, an administrator taken off the
// admin listing, and guests taken off every app all take effect at the next
// request, as a group change does, not at the next scheduled renewal.
func TestPolicyRemovalTakesEffectAtNextRequest(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	t.Run("domain", func(t *testing.T) {
		srv, sender := testServer(t)
		c := newClient(t, srv.Handler())
		loginAs(t, c, sender, "user@example.com", nil)
		if rec := c.get("/verify", anyGuard(t, srv)); rec.Code != http.StatusOK {
			t.Fatalf("initial /verify = %d, want 200", rec.Code)
		}
		unseedStaff(t, srv)
		rec := c.get("/verify", anyGuard(t, srv))
		if rec.Code == http.StatusOK {
			t.Fatal("de-listed person still admitted before the scheduled renewal")
		}
		if ck := c.cookies[session.SessionCookie]; ck != nil {
			t.Errorf("de-listed person's session cookie not cleared: %v", ck)
		}
	})
	t.Run("admin listing", func(t *testing.T) {
		srv, sender := testServer(t)
		c := newClient(t, srv.Handler())
		loginAs(t, c, sender, "admin@example.com", nil)
		if g := groupsAfter(t, srv, c, anyGuard(t, srv)); g != "admin" {
			t.Fatalf("initial groups = %q, want admin", g)
		}
		srv.policy = authz.NewPolicy(nil)
		rec := c.get("/verify", anyGuard(t, srv))
		if rec.Code != http.StatusOK || sessionOf(t, srv, c).Groups != "user" {
			t.Fatalf("de-listed admin = %d groups=%q, want 200 as user", rec.Code, sessionOf(t, srv, c).Groups)
		}
		if rec := c.get("/admin/", nil); rec.Code == http.StatusOK {
			t.Error("de-listed admin still reaches the admin pages")
		}
	})
	t.Run("admin listing, outside the staff domains", func(t *testing.T) {
		srv, sender := testServer(t)
		srv.policy = authz.NewPolicy([]string{"admin@example.com", "boss@other.org"})
		c := newClient(t, srv.Handler())
		loginAs(t, c, sender, "boss@other.org", nil)
		srv.policy = authz.NewPolicy([]string{"admin@example.com"})
		if rec := c.get("/verify", anyGuard(t, srv)); rec.Code == http.StatusOK {
			t.Fatal("de-listed admin outside the staff domains still admitted")
		}
	})
	t.Run("guests", func(t *testing.T) {
		srv, sender := guestServer(t)
		c := newClient(t, srv.Handler())
		loginGuest(t, c, sender, "stranger@other.org")
		guestRoute := anyGuard(t, srv)
		if rec := c.get("/verify", guestRoute); rec.Code != http.StatusOK {
			t.Fatalf("initial guest /verify = %d, want 200", rec.Code)
		}
		noGuestsAnywhere(t, srv)
		if rec := c.get("/verify", guestRoute); rec.Code == http.StatusOK {
			t.Fatal("guest still admitted after guests were turned off")
		}
	})
}
