package server

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// readsFailStore fails every read of the role data while fail is set, as a
// database that cannot be reached would.
type readsFailStore struct {
	store.Store
	fail atomic.Bool
}

var errUnreachable = errors.New("database is locked")

func (f *readsFailStore) ListRoleAssignments(ctx context.Context, app string) ([]store.RoleAssignment, error) {
	if f.fail.Load() {
		return nil, errUnreachable
	}
	return f.Store.ListRoleAssignments(ctx, app)
}

func (f *readsFailStore) ListGroupDomains(ctx context.Context) (map[string][]string, error) {
	if f.fail.Load() {
		return nil, errUnreachable
	}
	return f.Store.ListGroupDomains(ctx)
}

// Once the role data has not been read for outageCeiling, /verify answers 503
// for a person, a role guard and a network reader alike, and keeps the
// session; until then it decides from memory as before. The crossing and the
// recovery are each logged once, and the same session works again once the
// database can be read.
func TestOutageCeiling(t *testing.T) {
	srv, _ := rolesServer(t, "rdh=10.0.0.0/8")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "admin", Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})

	clock := time.Now().Truncate(time.Second)
	srv.now = func() time.Time { return clock }
	advance := func(d time.Duration) { clock = clock.Add(d) }
	fs := &readsFailStore{Store: srv.store}
	srv.store = fs

	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	p := mintSession(t, srv, session.Identity{Email: "user@example.com", Groups: "user"}, 24*time.Hour)
	anon := newClient(t, srv.Handler())
	person, admin, network := roleGuard("caffeine", ""), roleGuard("caffeine", "admin"), roleGuard("nd", "")
	check := func(when string, want int) {
		t.Helper()
		for name, got := range map[string]*http.Response{
			"a person":         p.get("/verify", person).Result(),
			"a role guard":     p.get("/verify", admin).Result(),
			"a network reader": anon.get("/verify", network).Result(),
		} {
			if got.StatusCode != want {
				t.Errorf("%s: %s answered %d, want %d", when, name, got.StatusCode, want)
			}
			if want == http.StatusServiceUnavailable && len(got.Cookies()) != 0 {
				t.Errorf("%s: %s's 503 set a cookie: %v", when, name, got.Cookies())
			}
		}
	}

	check("before the outage", http.StatusOK)
	fs.fail.Store(true)
	advance(outageCeiling - time.Second)
	check("just inside the ceiling", http.StatusOK)
	if strings.Contains(logs.String(), "answer 503") {
		t.Errorf("the crossing was logged early:\n%s", logs.String())
	}

	advance(time.Second)
	check("at the ceiling", http.StatusServiceUnavailable)
	advance(time.Hour)
	check("an hour past the ceiling", http.StatusServiceUnavailable)
	if n := strings.Count(logs.String(), "answer 503 until it can be read"); n != 1 {
		t.Errorf("the crossing was logged %d times, want once:\n%s", n, logs.String())
	}

	if n := liveCount(srv, "user@example.com"); n != 1 {
		t.Errorf("%d sessions after the outage, want the one kept", n)
	}

	fs.fail.Store(false)
	check("once reads recover", http.StatusOK)
	check("after the recovery", http.StatusOK)
	if n := strings.Count(logs.String(), "can be read again"); n != 1 {
		t.Errorf("the recovery was logged %d times, want once:\n%s", n, logs.String())
	}
}

// A renewal at the ceiling answers 503 and keeps the session. The admin pages
// and the refusal path renew through the same function as /verify.
func TestOutageCeilingRefusesRenewal(t *testing.T) {
	srv, _ := rolesServer(t, "")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	clock := time.Now().Truncate(time.Second)
	srv.now = func() time.Time { return clock }
	fs := &readsFailStore{Store: srv.store}
	srv.store = fs
	log.SetOutput(&bytes.Buffer{})
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	p := mintSession(t, srv, session.Identity{Email: "user@example.com", Groups: "user"}, 24*time.Hour)
	if rec := p.get("/verify", roleGuard("caffeine", "")); rec.Code != http.StatusOK {
		t.Fatalf("before the outage: %d", rec.Code)
	}
	fs.fail.Store(true)
	clock = clock.Add(outageCeiling)
	ck := p.cookies[session.SessionCookie]
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(ck)
	id, ok := srv.readSession(req, srv.now())
	if !ok {
		t.Fatal("the session does not read")
	}
	rec := httptest.NewRecorder()
	if srv.renewSession(rec, req, id, srv.now()) {
		t.Error("a renewal past the ceiling went ahead")
	}
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Set-Cookie") != "" {
		t.Errorf("renewal = %d, cookie %q; want 503 and the session kept", rec.Code, rec.Header().Get("Set-Cookie"))
	}
}
