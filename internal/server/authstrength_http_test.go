package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
)

// The same states as authstrength_model_test.go, through the whole server on
// a fake clock: the property is that a request reaches /verify with the admin
// group (once Remote-Groups; the gateway now sends none, and the session's
// groups and the admin pages carry the tier) only if the address is listed in ADMIN_EMAILS,
// the second step is fresh, and the factor is an authenticator code or a
// passkey. Each case is a sequence of real sign-ins, admin doors, passkey
// sign-ins, ADMIN_EMAILS changes and time passing, with /verify asked after
// every event. The same model decides what is expected, and a disagreement
// fails with the sequence that caused it.

var asHTTPOps = []string{"signin", "signin-passkey", "step-totp", "tick", "tick", "tick", "delist", "relist", "renew"}

func TestAuthStrengthRemoteGroupsProperty(t *testing.T) {
	// Standard build only: the admin door (/totp) and passkeys are closed in the demonstration build.
	standardOnly(t)
	seeds, n := asParams(t)
	if len(seeds) > 3 {
		seeds = seeds[:3]
	}
	n = min(n, 15)
	seen := map[string]int{}
	for _, seed := range seeds {
		for i := 0; i < n; i++ {
			asRunHTTP(t, seed, i, seen)
		}
	}
	t.Logf("states checked: %v", seen)
	for _, k := range []string{"tier held", "step lapsed", "listed, no second step", "not listed"} {
		if seen[k] < 5 {
			t.Errorf("the corpus reached %q only %d times", k, seen[k])
		}
	}
}

func asRunHTTP(t *testing.T, seed uint64, idx int, seen map[string]int) {
	t.Helper()
	srv, sender := pkServer(t, func(c *config.Config) {
		c.TOTPEnabled = true
		c.SessionTTL = 72 * time.Hour
	})
	// The authenticator code is checked against the real clock (totp.ValidateStep
	// accepts a step either side of it), so the codes are drawn in step order
	// from around the real time: setup takes the first of three, leaving two
	// admin doors for the sequence. A sequence's later step-ups are dropped.
	codes := &doorCodes{secret: provisionTOTP(t, srv, asAddr)}
	doors := 2
	start := time.Now()
	var clock atomic.Int64
	clock.Store(start.Unix())
	srv.now = func() time.Time { return time.Unix(clock.Load(), 0) }
	guard := anyGuard(t, srv)

	// An admin passkey, made at the door as an administrator makes one.
	setup := newClient(t, srv.Handler())
	phoneSignIn(t, setup, sender, asAddr)
	door := setup.get("/totp", phone).Body.String()
	offer := setup.postWith("/totp", url.Values{"code": {codes.next(t)}, "csrf": {extractCSRF(t, door)}}, phone)
	pk := passkeytest.New()
	if rec := register(t, setup, pk, offer.Body.String(), nil); rec.Code != http.StatusOK {
		t.Fatalf("admin passkey setup: %d", rec.Code)
	}

	m := &asModel{enabled: true, listed: true, now: clock.Load()}
	evs := asGen(seed, idx, asHTTPOps)
	// An emailed code here signs in a person of staff, an ordinary session.
	for i := range evs {
		evs[i].Kind = ""
	}
	var c *client
	var done []asEvent
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf("seed %d case %d: %s\n  sequence: %s\n  state: %+v", seed, idx, fmt.Sprintf(format, args...), asString(done), *m)
	}
	run := func(e asEvent) {
		done = append(done, e)
		m.apply(e)
		switch e.Op {
		case "signin":
			c = newClient(t, srv.Handler())
			loginAs(t, c, sender, asAddr, nil)
		case "signin-passkey":
			c = newClient(t, srv.Handler())
			if rec := signInWith(t, c, pk); rec.Code != http.StatusFound {
				fail("passkey sign-in = %d", rec.Code)
			}
		case "step-totp":
			page := c.get("/totp", nil)
			if page.Code != http.StatusOK {
				return // the door is closed to an address that is not listed
			}
			rec := c.postForm("/totp", url.Values{"code": {codes.next(t)}, "csrf": {extractCSRF(t, page.Body.String())}})
			// A computer is offered an admin passkey after the code (200);
			// the page also says the code was accepted.
			if rec.Code != http.StatusFound && !strings.Contains(rec.Body.String(), "Your code has been accepted") {
				fail("the door refused a right code: %d %s", rec.Code, rec.Body.String())
			}
		case "tick":
			clock.Add(int64(e.D / time.Second))
		case "delist":
			srv.policy = authz.NewPolicy(nil)
		case "relist":
			srv.policy = authz.NewPolicy([]string{asAddr})
		}
	}
	for k, e := range evs {
		if e.Op == "step-totp" {
			if doors == 0 {
				continue
			}
			doors--
		}
		if clock.Load()-start.Unix() > int64(60*time.Hour/time.Second) {
			break
		}
		run(e)
		rec := c.get("/verify", guard)
		if rec.Code != http.StatusOK {
			fail("/verify after event %d = %d, want 200", k, rec.Code)
		}
		m.apply(asEvent{Op: "renew"})
		// The gateway sends no Remote-Groups (the apps decide by Remote-Roles),
		// so the admin tier is read where it lives: the groups the session
		// carries after /verify, which Remote-Groups carried before, and the
		// admin pages, which open only to a session holding the tier.
		if g := rec.Header().Get("Remote-Groups"); authz.HasGroup(g, authz.RoleAdmin) {
			fail("Remote-Groups = %q carries admin, but the gateway sends none", g)
		}
		// Remote-Roles carries app roles only. The guard's app (anyGuard) holds
		// just its User role, so an admin there, or the tier's group name,
		// could only have come from the gateway's own admin tier.
		roles := rec.Header().Get("Remote-Roles")
		if authz.HasGroup(roles, authz.RoleAdmin) || strings.Contains(strings.ToLower(roles), authz.RoleAdmin) {
			fail("Remote-Roles = %q carries the admin tier to an app", roles)
		}
		groups := sessionOf(t, srv, c).Groups
		got := authz.HasGroup(groups, authz.RoleAdmin)
		if got && !(m.listed && m.fresh() && (m.factor == asTOTP || m.factor == asPasskey)) {
			fail("session groups %q carry admin, but listed=%v fresh=%v factor=%s", groups, m.listed, m.fresh(), m.factor)
		}
		want := m.listed && m.fresh() && m.factor != asNone
		if got != want {
			fail("session groups %q, model says admin=%v", groups, want)
		}
		switch {
		case want:
			seen["tier held"]++
		case m.listed && m.factor != asNone:
			seen["step lapsed"]++
		case m.listed:
			seen["listed, no second step"]++
		default:
			seen["not listed"]++
		}
		if pages := c.get("/admin/", nil); (pages.Code == http.StatusOK) != want {
			fail("/admin/ = %d (Location %q), model says the tier is held=%v", pages.Code, pages.Header().Get("Location"), want)
		}
	}
}
