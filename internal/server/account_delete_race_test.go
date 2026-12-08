package server

import (
	"context"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// deleteHookStore runs a hook at chosen store calls, once each, so a test can
// land a deletion at an exact point of another request.
type deleteHookStore struct {
	store.Store
	mu sync.Mutex
	// beforeChallenge runs as a passkey registration spends its challenge,
	// before the registration takes the lock to save the passkey.
	beforeChallenge func()
	// atCreatePasskey runs as the passkey is saved, under the lock.
	atCreatePasskey func()
	// afterConsume runs once an emailed code has been accepted, before the
	// sign-in takes the lock to start its session.
	afterConsume func()
	// atGroupsFor runs at each read of an address's groups.
	atGroupsFor func(email string) error
	// failRoles makes every read of the role assignments fail.
	failRoles bool
}

func (h *deleteHookStore) ListRoleAssignments(ctx context.Context, app string) ([]store.RoleAssignment, error) {
	h.mu.Lock()
	fail := h.failRoles
	h.mu.Unlock()
	if fail {
		return nil, errors.New("disk full")
	}
	return h.Store.ListRoleAssignments(ctx, app)
}

func (h *deleteHookStore) take(f *func()) func() {
	h.mu.Lock()
	defer h.mu.Unlock()
	g := *f
	*f = nil
	return g
}

func (h *deleteHookStore) UseChallenge(ctx context.Context, hash []byte, until, now time.Time) (bool, error) {
	if f := h.take(&h.beforeChallenge); f != nil {
		f()
	}
	return h.Store.UseChallenge(ctx, hash, until, now)
}

func (h *deleteHookStore) CreatePasskey(ctx context.Context, p store.Passkey) (int64, error) {
	if f := h.take(&h.atCreatePasskey); f != nil {
		f()
	}
	return h.Store.CreatePasskey(ctx, p)
}

func (h *deleteHookStore) ConsumeCode(ctx context.Context, email, clientIP, candidateHash string, maxAttempts, maxTotalAttempts int, day string, maxDailyWrong, siteDailyWrong int, now time.Time) (store.ConsumeResult, store.CodeCounts, error) {
	res, counts, err := h.Store.ConsumeCode(ctx, email, clientIP, candidateHash, maxAttempts, maxTotalAttempts, day, maxDailyWrong, siteDailyWrong, now)
	if f := h.take(&h.afterConsume); f != nil {
		f()
	}
	return res, counts, err
}

func (h *deleteHookStore) GroupsForEmail(ctx context.Context, email string) ([]string, error) {
	h.mu.Lock()
	f := h.atGroupsFor
	h.mu.Unlock()
	if f != nil {
		if err := f(email); err != nil {
			return nil, err
		}
	}
	return h.Store.GroupsForEmail(ctx, email)
}

// asyncDelete deletes the guest's account in another goroutine. wait blocks
// until it has finished and returns its error; finished reports whether it
// has, waiting at most d.
type asyncDelete struct {
	fin chan struct{}
	err error
}

func startDelete(srv *Server, id *session.Identity) *asyncDelete {
	d := &asyncDelete{fin: make(chan struct{})}
	go func() {
		_, _, d.err = srv.deleteGuestAccount(context.Background(), id, srv.now())
		close(d.fin)
	}()
	return d
}

func (d *asyncDelete) finished(within time.Duration) bool {
	select {
	case <-d.fin:
		return true
	case <-time.After(within):
		return false
	}
}

func (d *asyncDelete) wait() error {
	<-d.fin
	return d.err
}

// guestOnPhone signs a stranger in as a guest from a phone on a server with
// passkeys, and returns the passkey offer.
func guestOnPhone(t *testing.T) (*Server, *captureSender, *client, string) {
	t.Helper()
	srv, sender := pkNetworkServer(t, func(c *config.Config) { c.DefaultRedirect = openHostRD })
	openToGuestsForTest(t, srv, "apply")
	g := newClient(t, srv.Handler())
	offer := phoneSignIn(t, g, sender, strangerAddr)
	if id := sessionOf(t, srv, g); id.Kind != session.KindGuest {
		t.Fatalf("signed in as kind %q, want a guest", id.Kind)
	}
	return srv, sender, g, offer.Body.String()
}

// A passkey registration racing a deletion never leaves a passkey behind. A
// deletion that lands before the registration saves its passkey ends the
// session, and the save is refused. A deletion that starts while the save
// holds the lock waits for it, then removes the passkey with the rest.
func TestPasskeyRegistrationRacingDeletion(t *testing.T) {
	// Standard build only: passkeys are closed in the demonstration build.
	standardOnly(t)
	for _, when := range []string{"before the save", "during the save"} {
		t.Run(when, func(t *testing.T) {
			srv, _, g, offer := guestOnPhone(t)
			id := sessionOf(t, srv, g)
			hs := &deleteHookStore{Store: srv.store}
			srv.store = hs
			srv.passkeyChallenges.store = hs
			var d *asyncDelete
			if when == "before the save" {
				hs.beforeChallenge = func() {
					d = startDelete(srv, id)
					if err := d.wait(); err != nil {
						t.Errorf("delete: %v", err)
					}
				}
			} else {
				hs.atCreatePasskey = func() {
					d = startDelete(srv, id)
					if d.finished(200 * time.Millisecond) {
						t.Error("the deletion ran while the passkey was being saved under the lock")
					}
				}
			}
			register(t, g, passkeytest.New(), offer, nil)
			if d == nil {
				t.Fatal("the deletion never ran")
			}
			if err := d.wait(); err != nil {
				t.Fatalf("delete: %v", err)
			}
			if keys, _ := srv.store.ListPasskeys(context.Background(), strangerAddr); len(keys) != 0 {
				t.Errorf("%d passkeys survived the deletion", len(keys))
			}
			if n := liveCount(srv, strangerAddr); n != 0 {
				t.Errorf("%d sessions survived the deletion", n)
			}
		})
	}
}

// An emailed-code sign-in under way when the account is deleted starts no
// session: the code was accepted before the deletion, and the session would
// start after it.
func TestCodeSignInRacingDeletion(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender, tab, _ := guestAccount(t)
	b := newClient(t, srv.Handler())
	sender.reset()
	b.postForm("/request", url.Values{"email": {deleteGuest}, "rd": {openHostRD}})
	code := sender.code()
	if code == "" {
		t.Fatal("no code sent")
	}
	id := readSession(t, srv, tab)
	hs := &deleteHookStore{Store: srv.store}
	srv.store = hs
	ran := false
	hs.afterConsume = func() {
		if _, live, err := srv.deleteGuestAccount(context.Background(), id, srv.now()); err != nil || !live {
			t.Errorf("delete: live %v, %v", live, err)
		}
		ran = true
	}
	rec := b.postForm("/verify-code", url.Values{"code": {code}, "rd": {openHostRD}})
	if !ran {
		t.Fatal("the deletion did not run during the sign-in")
	}
	if b.cookies[session.SessionCookie] != nil {
		t.Errorf("the sign-in under way started a session after the deletion: %d", rec.Code)
	}
	// The code is spent, so the person is sent to sign in again.
	if body := html.UnescapeString(rec.Body.String()); rec.Code != http.StatusConflict || !strings.Contains(body, msgSignInCutOff) || !strings.Contains(body, msgSignInCutOffTitle) || !strings.Contains(body, "/login?rd=") {
		t.Errorf("the refused sign-in = %d, want 409 with the approved wording and a link to sign in:\n%s", rec.Code, body)
	}
	// Nothing of the refused sign-in survives: its state cookie is cleared.
	for name := range b.cookies {
		if strings.HasSuffix(name, session.StateCookie) {
			t.Errorf("the refused sign-in left its state cookie %s", name)
		}
	}
	if n := liveCount(srv, deleteGuest); n != 0 {
		t.Errorf("%d sessions live after the deletion", n)
	}
}

// The same holds for a sign out on every device: a sign-in under way when it
// lands starts no session. A sign-in begun after it starts one as usual.
func TestCodeSignInRacingSignOutEverywhere(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	a, b := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, a, sender, "amy@example.com", nil)
	sender.reset()
	b.postForm("/request", url.Values{"email": {"amy@example.com"}})
	code := sender.code()
	hs := &deleteHookStore{Store: srv.store}
	srv.store = hs
	hs.afterConsume = func() {
		if err := srv.endSessions(context.Background(), "amy@example.com", srv.now()); err != nil {
			t.Error(err)
		}
	}
	b.postForm("/verify-code", url.Values{"code": {code}})
	if b.cookies[session.SessionCookie] != nil || liveCount(srv, "amy@example.com") != 0 {
		t.Fatal("a sign-in under way outlived a sign out on every device")
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	if verifyAny(t, srv, c).Code != http.StatusOK {
		t.Error("a sign-in begun after the sign out did not start a session")
	}
}

// A cutoff read from the database at start is known only to the second: it
// refuses a sign-in that began in an earlier second, and not one that began
// in a later second.
func TestSignInEndedBySecondsCutoff(t *testing.T) {
	srv, _ := testServer(t)
	now := time.Now()
	srv.live.mu.Lock()
	srv.live.cutoffs["amy@example.com"] = now.Unix()
	srv.live.mu.Unlock()
	id := session.Identity{Email: "amy@example.com"}
	if !srv.signInEnded(id, now.Add(-time.Second)) {
		t.Error("a sign-in from the second before the cutoff was not refused")
	}
	if srv.signInEnded(id, now.Add(time.Second)) {
		t.Error("a sign-in from the second after the cutoff was refused")
	}
	if srv.signInEnded(session.Identity{Email: "amy@example.com", Kind: session.KindBreakGlass}, now.Add(-time.Second)) {
		t.Error("a card's session was refused by an address's cutoff")
	}
}

// A press whose session has ended by the time the lock is held deletes
// nothing, shows the approved expiry message and leaves the browser's cookie.
func TestAccountDeleteAfterTheSessionEnded(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, tab, _ := guestAccount(t)
	csrf := adminCSRF(t, tab, "/account/delete")
	sid := readSession(t, srv, tab).SID
	hs := &deleteHookStore{Store: srv.store}
	srv.store = hs
	var once sync.Once
	hs.atGroupsFor = func(string) error {
		// Only a read made outside the lock: the one on the page, before the
		// deletion takes it.
		if !srv.live.write.TryLock() {
			return nil
		}
		srv.live.write.Unlock()
		once.Do(func() {
			if _, err := srv.endSessionsWhere(context.Background(), func(x *store.Session) bool { return x.ID == sid }); err != nil {
				t.Error(err)
			}
		})
		return nil
	}
	before := tab.cookies[session.SessionCookie]
	rec := tab.postForm("/account/delete", url.Values{"csrf": {csrf}})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "This page had expired, so we have not deleted your account. Open Your sessions and try again.") {
		t.Fatalf("delete after the session ended = %d %q", rec.Code, rec.Body.String())
	}
	if ck := tab.cookies[session.SessionCookie]; ck == nil || ck.Value != before.Value {
		t.Error("the browser's cookie was cleared or changed")
	}
	if pks, code, groups := accountData(t, srv, deleteGuest); pks != 1 || !code || len(groups) != 2 {
		t.Errorf("something was deleted: %d passkeys, code %v, groups %v", pks, code, groups)
	}
	if authEvents(t, srv, deleteGuest)[store.AuthEventAccountDelete] != 0 {
		t.Error("the deletion was recorded")
	}
}

// Each guest-only check refuses on its own, under the lock, with every other
// check passing: the identity's kind, the live session's kind, the live
// session's address, and the address being only a guest's now.
func TestAccountDeleteChecksEachRefuseAlone(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	ctx := context.Background()
	t.Run("identity kind", func(t *testing.T) {
		srv, _, tab, _ := guestAccount(t)
		id := readSession(t, srv, tab)
		id.Kind = ""
		if _, _, err := srv.deleteGuestAccount(ctx, id, srv.now()); !errors.Is(err, errNotAGuest) {
			t.Errorf("err = %v, want errNotAGuest", err)
		}
		if liveCount(srv, deleteGuest) != 2 {
			t.Error("a session ended")
		}
	})
	t.Run("live session kind", func(t *testing.T) {
		srv, _ := guestServer(t)
		const addr = "nobody@elsewhere.org"
		c := mintSession(t, srv, session.Identity{Email: addr, Groups: "user", Kind: session.KindMember}, time.Hour)
		id := readSession(t, srv, c)
		id.Kind = session.KindGuest
		if _, _, err := srv.deleteGuestAccount(ctx, id, srv.now()); !errors.Is(err, errNotAGuest) {
			t.Errorf("err = %v, want errNotAGuest", err)
		}
		if liveCount(srv, addr) != 1 {
			t.Error("the session ended")
		}
	})
	t.Run("live session address", func(t *testing.T) {
		srv, sender, tab, _ := guestAccount(t)
		someone := newClient(t, srv.Handler())
		loginGuest(t, someone, sender, "someone@elsewhere.org")
		id := readSession(t, srv, someone)
		id.Email = deleteGuest
		if _, _, err := srv.deleteGuestAccount(ctx, id, srv.now()); !errors.Is(err, errNotAGuest) {
			t.Errorf("err = %v, want errNotAGuest", err)
		}
		if liveCount(srv, deleteGuest) != 2 || liveCount(srv, "someone@elsewhere.org") != 1 || verifyAny(t, srv, tab).Code != http.StatusOK {
			t.Error("a session ended")
		}
	})
	// An address added to ADMIN_EMAILS while it holds a guest session holds
	// no app role, so only the administrator test refuses it. The mutation
	// catalogue (SM54) found that no case reached that test.
	t.Run("address now an administrator", func(t *testing.T) {
		const addr = "boss@elsewhere.org"
		srv, _ := guestServerWith(t, func(c *config.Config) { c.AdminEmails = append(c.AdminEmails, addr) })
		c := mintSession(t, srv, session.Identity{Email: addr, Groups: "guest", Kind: session.KindGuest}, time.Hour)
		id := readSession(t, srv, c)
		if _, _, err := srv.deleteGuestAccount(ctx, id, srv.now()); !errors.Is(err, errNotAGuest) {
			t.Errorf("err = %v, want errNotAGuest", err)
		}
		if liveCount(srv, addr) != 1 {
			t.Error("the session ended")
		}
	})
	t.Run("address now a member", func(t *testing.T) {
		srv, _, tab, _ := guestAccount(t)
		id := readSession(t, srv, tab)
		testGuardApp(t, srv, "closed")
		mustAssign(t, srv, store.RoleAssignment{App: "closed", Role: "user", Kind: store.AssignPerson, Ref: deleteGuest, How: store.AssignedByAdmin})
		srv.forgetRoles()
		if _, _, err := srv.deleteGuestAccount(ctx, id, srv.now()); !errors.Is(err, errNotAGuest) {
			t.Errorf("err = %v, want errNotAGuest", err)
		}
		if pks, _, _ := accountData(t, srv, deleteGuest); pks != 1 || liveCount(srv, deleteGuest) != 2 {
			t.Error("something was deleted")
		}
	})
}

// A failed read of the address's lists refuses, on the page and under the
// lock: the gateway cannot show the address is only a guest's.
func TestAccountDeleteFailsClosed(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, tab, _ := guestAccount(t)
	csrf := adminCSRF(t, tab, "/account/delete")
	id := readSession(t, srv, tab)
	hs := &deleteHookStore{Store: srv.store}
	srv.store = hs
	hs.atGroupsFor = func(string) error { return errors.New("disk full") }
	if strings.Contains(tab.get("/sessions", nil).Body.String(), "/account/delete") {
		t.Error("Your sessions offers the link while the lists cannot be read")
	}
	if rec := tab.postForm("/account/delete", url.Values{"csrf": {csrf}}); rec.Code != http.StatusFound || strings.Contains(rec.Body.String(), msgDelDone) {
		t.Errorf("the delete = %d", rec.Code)
	}
	if _, _, err := srv.deleteGuestAccount(context.Background(), id, srv.now()); !errors.Is(err, errNotAGuest) {
		t.Errorf("under the lock: err = %v, want errNotAGuest", err)
	}
	if pks, _, _ := accountData(t, srv, deleteGuest); pks != 1 || liveCount(srv, deleteGuest) != 2 {
		t.Error("something was deleted")
	}
}

// A post with Origin: null, as a sandboxed frame or some redirects send,
// from a sibling site is refused.
func TestAccountDeleteRefusesNullOriginSameSite(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, tab, _ := guestAccount(t)
	csrf := adminCSRF(t, tab, "/account/delete")
	req := httptest.NewRequest(http.MethodPost, "/account/delete", strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "null")
	req.Header.Set("Sec-Fetch-Site", "same-site")
	if rec := tab.do(req); rec.Code != http.StatusForbidden {
		t.Errorf("Origin null, same-site = %d, want 403", rec.Code)
	}
	if liveCount(srv, deleteGuest) != 2 {
		t.Error("the account was deleted")
	}
}

// Taking the guest off a list marks the memberships as changed, so sessions
// work their groups out again.
func TestAccountDeleteMarksGroupsChanged(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, tab, _ := guestAccount(t)
	srv.live.mu.Lock()
	srv.live.groupsChangedAt = 0
	srv.live.mu.Unlock()
	tab.postForm("/account/delete", url.Values{"csrf": {adminCSRF(t, tab, "/account/delete")}})
	if liveCount(srv, deleteGuest) != 0 {
		t.Fatal("the account was not deleted")
	}
	srv.live.mu.RLock()
	got := srv.live.groupsChangedAt
	srv.live.mu.RUnlock()
	if got == 0 {
		t.Error("taking the guest off a list did not mark the memberships as changed")
	}
}

// The deletion keeps the address's wrong-code counters, so it cannot reset
// the cap on guessing codes.
func TestAccountDeleteKeepsWrongCodeCounters(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, tab, _ := guestAccount(t)
	b := newClient(t, srv.Handler())
	sender.reset()
	b.postForm("/request", url.Values{"email": {deleteGuest}, "rd": {openHostRD}})
	b.postForm("/verify-code", url.Values{"code": {"00000000"}, "rd": {openHostRD}})
	ctx := context.Background()
	day := srv.codeDay(srv.now())
	before, err := srv.store.WrongCodesToday(ctx, deleteGuest, day)
	if err != nil || before == 0 {
		t.Fatalf("no wrong code was counted: %d %v", before, err)
	}
	tab.postForm("/account/delete", url.Values{"csrf": {adminCSRF(t, tab, "/account/delete")}})
	if liveCount(srv, deleteGuest) != 0 {
		t.Fatal("the account was not deleted")
	}
	if after, err := srv.store.WrongCodesToday(ctx, deleteGuest, day); err != nil || after != before {
		t.Errorf("the wrong-code count is %d (%v), was %d", after, err, before)
	}
}

// After a deletion on a server with passkeys, the page asks this browser to
// forget the account's passkeys, as removing one passkey does.
func TestAccountDeleteForgetsThePasskeysHere(t *testing.T) {
	// Standard build only: passkeys are closed in the demonstration build.
	standardOnly(t)
	srv, _, g, offer := guestOnPhone(t)
	a := passkeytest.New()
	if rec := register(t, g, a, offer, nil); rec.Code != http.StatusOK {
		t.Fatalf("register = %d", rec.Code)
	}
	keys, _ := srv.store.ListPasskeys(context.Background(), strangerAddr)
	if len(keys) != 1 {
		t.Fatalf("%d passkeys", len(keys))
	}
	page := g.get("/account/delete", phone).Body.String()
	rec := g.postWith("/account/delete", url.Values{"csrf": {extractCSRF(t, page)}}, phone)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, msgDelDone) {
		t.Fatalf("delete = %d %q", rec.Code, body)
	}
	if !strings.Contains(body, `id="passkey-gone"`) || !strings.Contains(body, `data-gone="`+enc(keys[0].CredentialID)+`"`) || !strings.Contains(body, `src="/passkey.js"`) {
		t.Errorf("the page does not ask the browser to forget the passkey: %q", body)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "/passkey.js") {
		t.Errorf("the page's policy does not allow passkey.js: %s", csp)
	}
}

// A guest whose address has an open invitation is refused: accepting it
// would make them a member.
func TestAccountDeleteRefusesAGuestWithAnInvitation(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _, tab, _ := guestAccount(t)
	id := readSession(t, srv, tab)
	testGuardApp(t, srv, "closed")
	now := time.Now()
	if _, err := srv.store.CreateInvitations(context.Background(), []store.Invitation{{
		Email: deleteGuest, App: "closed", Role: "user", TokenHash: "h", CreatedBy: "admin@example.com",
		CreatedAt: now, SentAt: now, ExpiresAt: now.Add(inviteTTL),
	}}, nil); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	if _, _, err := srv.deleteGuestAccount(context.Background(), id, srv.now()); !errors.Is(err, errNotAGuest) {
		t.Errorf("err = %v, want errNotAGuest", err)
	}
	if pks, _, _ := accountData(t, srv, deleteGuest); pks != 1 || liveCount(srv, deleteGuest) != 2 {
		t.Error("something was deleted")
	}
}

// Role data older than the cache allows, because the reads keep failing,
// refuses: the gateway cannot show the address is only a guest's.
func TestAccountDeleteRefusesOnStaleRoleData(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, _, tab, _ := guestAccount(t)
	id := readSession(t, srv, tab)
	srv.roleData(context.Background())
	hs := &deleteHookStore{Store: srv.store, failRoles: true}
	srv.store = hs
	srv.roleCache.mu.Lock()
	srv.roleCache.at = srv.now().Add(-roleCacheTTL - time.Second)
	srv.roleCache.mu.Unlock()
	if _, _, err := srv.deleteGuestAccount(context.Background(), id, srv.now()); !errors.Is(err, errNotAGuest) {
		t.Errorf("err = %v, want errNotAGuest", err)
	}
	if pks, _, _ := accountData(t, srv, deleteGuest); pks != 1 || liveCount(srv, deleteGuest) != 2 {
		t.Error("something was deleted")
	}
}

// A copy just read is fresh, judged at the moment it was read.
func TestRoleDataFreshJustRead(t *testing.T) {
	srv, _ := testServer(t)
	srv.forgetRoles()
	if _, fresh := srv.roleDataFresh(context.Background()); !fresh {
		t.Error("role data just read is not fresh")
	}
}

// A cutoff stored while the clock ran ahead is brought back to now at
// start, refuses no sign-in begun now, and is brought back to now when
// another is written.
func TestFutureCutoffRefusesNothing(t *testing.T) {
	srv, sender := testServer(t)
	ctx := context.Background()
	now := time.Now()
	ahead := now.Add(time.Hour)
	if err := srv.store.EndSessionsBefore(ctx, "amy@example.com", ahead); err != nil {
		t.Fatal(err)
	}
	l, err := loadSessions(ctx, srv.store, now)
	if err != nil {
		t.Fatal(err)
	}
	if l.cutoffs["amy@example.com"] != now.Unix() {
		t.Errorf("the stored cutoff loaded as %d, want now (%d)", l.cutoffs["amy@example.com"], now.Unix())
	}

	srv.live.mu.Lock()
	srv.live.cutoffs["amy@example.com"] = ahead.Unix()
	srv.live.cutoffAt["amy@example.com"] = ahead
	srv.live.cutoffs[everyoneKey] = ahead.Unix()
	srv.live.mu.Unlock()
	if srv.signInEnded(session.Identity{Email: "amy@example.com"}, srv.now()) {
		t.Error("a cutoff in the future refused a sign-in begun now")
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "amy@example.com", nil)
	if verifyAny(t, srv, c).Code != http.StatusOK {
		t.Error("a sign-in was refused by a cutoff in the future")
	}

	if err := srv.writeCutoff(ctx, "amy@example.com", now); err != nil {
		t.Fatal(err)
	}
	srv.live.mu.RLock()
	gotSec, gotAt := srv.live.cutoffs["amy@example.com"], srv.live.cutoffAt["amy@example.com"]
	srv.live.mu.RUnlock()
	if gotSec != now.Unix() || !gotAt.Equal(now) {
		t.Errorf("writing a cutoff left %d and %v, want now", gotSec, gotAt)
	}
}

// The cutoff is the moment the lock is held, not the moment the press began,
// so a sign-in begun in between is refused too.
func TestCutoffTakenUnderTheLock(t *testing.T) {
	srv, _ := testServer(t)
	pressed := srv.now().Add(-time.Second)
	began := srv.now()
	if err := srv.endSessions(context.Background(), "amy@example.com", pressed); err != nil {
		t.Fatal(err)
	}
	if !srv.signInEnded(session.Identity{Email: "amy@example.com"}, began) {
		t.Error("a sign-in begun after the press but before the lock was not refused")
	}
}
