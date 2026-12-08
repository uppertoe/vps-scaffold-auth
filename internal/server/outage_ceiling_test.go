package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The five reads roleData makes. readsFailStore fails any of them by name.
const (
	readAssignments = "assignments"
	readDomains     = "domains"
	readCards       = "cards"
	readInvitations = "invitations"
	readGroups      = "groups"
)

var roleReads = []string{readAssignments, readDomains, readCards, readInvitations, readGroups}

// readsFailStore fails the role data reads named in failing, as a database
// that cannot be reached would, or one with a single table that cannot be
// read while the rest of it works.
type readsFailStore struct {
	store.Store
	mu      sync.Mutex
	failing map[string]bool
}

var errUnreachable = errors.New("database is locked")

func (f *readsFailStore) fail(reads ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failing = map[string]bool{}
	for _, r := range reads {
		f.failing[r] = true
	}
}

func (f *readsFailStore) failsAll() { f.fail(roleReads...) }
func (f *readsFailStore) recover()  { f.fail() }

func (f *readsFailStore) fails(read string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failing[read]
}

func (f *readsFailStore) ListRoleAssignments(ctx context.Context, app string) ([]store.RoleAssignment, error) {
	if f.fails(readAssignments) {
		return nil, errUnreachable
	}
	return f.Store.ListRoleAssignments(ctx, app)
}

func (f *readsFailStore) ListGroupDomains(ctx context.Context) (map[string][]string, error) {
	if f.fails(readDomains) {
		return nil, errUnreachable
	}
	return f.Store.ListGroupDomains(ctx)
}

func (f *readsFailStore) ListBreakGlassCodes(ctx context.Context) ([]store.BreakGlassCode, error) {
	if f.fails(readCards) {
		return nil, errUnreachable
	}
	return f.Store.ListBreakGlassCodes(ctx)
}

func (f *readsFailStore) ListInvitations(ctx context.Context) ([]store.Invitation, error) {
	if f.fails(readInvitations) {
		return nil, errUnreachable
	}
	return f.Store.ListInvitations(ctx)
}

func (f *readsFailStore) ListGroups(ctx context.Context) ([]store.Group, error) {
	if f.fails(readGroups) {
		return nil, errUnreachable
	}
	return f.Store.ListGroups(ctx)
}

// outageRig is a gateway on a fake clock whose role data reads can be made
// to fail, with a staff person, a role guard and a network reader, and the
// log captured.
type outageRig struct {
	srv    *Server
	sender *captureSender
	fs     *readsFailStore
	clock  time.Time
	logs   *proclogtest.Buffer
	person *client
	anon   *client
	guards map[string]map[string]string
	t      *testing.T
}

func newOutageRig(t *testing.T) *outageRig {
	t.Helper()
	srv, sender := rolesServer(t, "rdh=10.0.0.0/8")
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "admin", Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	o := &outageRig{srv: srv, sender: sender, clock: time.Now().Truncate(time.Second), logs: proclogtest.Capture(t), t: t}
	srv.now = func() time.Time { return o.clock }
	o.fs = &readsFailStore{Store: srv.store}
	srv.store = o.fs
	o.person = mintSession(t, srv, session.Identity{Email: "user@example.com", Groups: "user"}, 24*time.Hour)
	o.anon = newClient(t, srv.Handler())
	o.guards = map[string]map[string]string{
		"a person":         roleGuard("caffeine", ""),
		"a role guard":     roleGuard("caffeine", "admin"),
		"a network reader": roleGuard("nd", ""),
	}
	return o
}

func (o *outageRig) advance(d time.Duration) { o.clock = o.clock.Add(d) }

// verify answers /verify for one kind of reader.
func (o *outageRig) verify(kind string) *http.Response {
	c := o.person
	if kind == "a network reader" {
		c = o.anon
	}
	return c.get("/verify", o.guards[kind]).Result()
}

// check fails unless every kind of reader is answered want, and a 503 sets
// no cookie.
func (o *outageRig) check(when string, want int) {
	o.t.Helper()
	for kind := range o.guards {
		got := o.verify(kind)
		if got.StatusCode != want {
			o.t.Errorf("%s: %s answered %d, want %d", when, kind, got.StatusCode, want)
		}
		if want == http.StatusServiceUnavailable && len(got.Cookies()) != 0 {
			o.t.Errorf("%s: %s's 503 set a cookie: %v", when, kind, got.Cookies())
		}
	}
}

func (o *outageRig) count(s string) int { return strings.Count(o.logs.String(), s) }

const (
	logCrossed   = "are refused until it can be read"
	logRecovered = "can be read again"
)

// Once the role data has not been read for outageCeiling, /verify answers 503
// for a person, a role guard and a network reader alike, and keeps the
// session; until then it decides from memory as before. The crossing and the
// recovery are each logged once, and the same session works again once the
// database can be read.
func TestOutageCeiling(t *testing.T) {
	o := newOutageRig(t)
	o.check("before the outage", http.StatusOK)
	o.fs.failsAll()
	o.advance(outageCeiling - time.Second)
	o.check("just inside the ceiling", http.StatusOK)
	if o.count(logCrossed) != 0 {
		t.Errorf("the crossing was logged early:\n%s", o.logs)
	}
	o.advance(time.Second)
	o.check("at the ceiling", http.StatusServiceUnavailable)
	o.advance(time.Hour)
	o.check("an hour past the ceiling", http.StatusServiceUnavailable)
	if n := o.count(logCrossed); n != 1 {
		t.Errorf("the crossing was logged %d times, want once:\n%s", n, o.logs)
	}
	if n := liveCount(o.srv, "user@example.com"); n != 1 {
		t.Errorf("%d sessions after the outage, want the one kept", n)
	}
	o.fs.recover()
	o.check("once reads recover", http.StatusOK)
	o.check("after the recovery", http.StatusOK)
	if n := o.count(logRecovered); n != 1 {
		t.Errorf("the recovery was logged %d times, want once:\n%s", n, o.logs)
	}
}

// Requests closer together than roleCacheTTL throughout an outage still reach
// the ceiling: a request answered from the cache does not count as a read.
func TestOutageCeilingWithSteadyTraffic(t *testing.T) {
	o := newOutageRig(t)
	o.check("before the outage", http.StatusOK)
	o.fs.failsAll()
	start := o.clock
	for o.clock.Sub(start) < outageCeiling+roleCacheTTL {
		o.advance(10 * time.Second)
		o.verify("a person")
	}
	o.check("past the ceiling under steady traffic", http.StatusServiceUnavailable)
}

// Each of the five reads failing alone, while the rest of the database works,
// stops the clock: the copy is a whole read or none.
func TestOutageCeilingEachReadAlone(t *testing.T) {
	for _, read := range roleReads {
		t.Run(read, func(t *testing.T) {
			o := newOutageRig(t)
			o.check("before the outage", http.StatusOK)
			o.fs.fail(read)
			o.advance(outageCeiling)
			o.check("with "+read+" failing", http.StatusServiceUnavailable)
			o.fs.recover()
			o.check("after "+read+" recovers", http.StatusOK)
		})
	}
}

// A second outage after a recovery logs its crossing again, and each recovery
// is logged once, however many reads succeed after it.
func TestOutageCeilingLogsEachOutage(t *testing.T) {
	o := newOutageRig(t)
	for i := 1; i <= 2; i++ {
		o.check("before the outage", http.StatusOK)
		o.fs.failsAll()
		o.advance(outageCeiling)
		o.check("in the outage", http.StatusServiceUnavailable)
		if n := o.count(logCrossed); n != i {
			t.Errorf("outage %d: %d crossings logged, want %d:\n%s", i, n, i, o.logs)
		}
		o.fs.recover()
		for range 3 {
			o.check("after the outage", http.StatusOK)
			o.advance(roleCacheTTL)
		}
		if n := o.count(logRecovered); n != i {
			t.Errorf("outage %d: %d recoveries logged, want %d:\n%s", i, n, i, o.logs)
		}
	}
}

// A gateway whose only traffic is network readers notices the recovery: the
// refusal itself reads the store again.
func TestOutageCeilingNetworkOnlyRecovers(t *testing.T) {
	o := newOutageRig(t)
	if got := o.verify("a network reader").StatusCode; got != http.StatusOK {
		t.Fatalf("before the outage: %d", got)
	}
	o.fs.failsAll()
	o.advance(outageCeiling)
	if got := o.verify("a network reader").StatusCode; got != http.StatusServiceUnavailable {
		t.Errorf("past the ceiling: %d, want 503", got)
	}
	o.fs.recover()
	o.advance(roleCacheTTL)
	if got := o.verify("a network reader").StatusCode; got != http.StatusOK {
		t.Errorf("after the recovery: %d, want 200", got)
	}
}

// A renewal at the ceiling answers 503 and keeps the session. The admin pages
// and the refusal path renew through the same function as /verify.
func TestOutageCeilingRefusesRenewal(t *testing.T) {
	o := newOutageRig(t)
	o.check("before the outage", http.StatusOK)
	o.fs.failsAll()
	o.advance(outageCeiling)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(o.person.cookies[session.SessionCookie])
	id, ok := o.srv.readSession(req, o.srv.now())
	if !ok {
		t.Fatal("the session does not read")
	}
	rec := httptest.NewRecorder()
	if o.srv.renewSession(rec, req, id, o.srv.now()) {
		t.Error("a renewal past the ceiling went ahead")
	}
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Set-Cookie") != "" {
		t.Errorf("renewal = %d, cookie %q; want 503 and the session kept", rec.Code, rec.Header().Get("Set-Cookie"))
	}
}

// Past the ceiling every other caller of rolesUnavailable behaves as it does
// before the role data has ever been read (TestRoleDataNeverLoaded): a code
// request and a code are answered 503 with nothing sent or spent, the members
// endpoint answers 503, and a feed sync fails and keeps its members. Once a
// read succeeds, the code entered during the outage still signs in, so it was
// not spent.
func TestOutageCeilingOutsideVerify(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	var body atomic.Value
	var hits atomic.Int32
	body.Store(`["amy@example.com"]`)
	ts := feedEndpoint(t, &body, &hits)
	srv, sender := staffServer(t, ts.URL)
	ctx := context.Background()
	clock := time.Now().Truncate(time.Second)
	srv.now = func() time.Time { return clock }
	srv.members = newMembersAPI([]config.MemberReader{{App: "digest", Token: digestToken, Groups: []string{"coordinators"}}})
	if err := srv.store.CreateGroup(ctx, "coordinators", ""); err != nil {
		t.Fatal(err)
	}
	approveReaders(t, srv)
	if err := addGroupMember(ctx, srv.store, "coordinators", "amy@example.com"); err != nil {
		t.Fatal(err)
	}
	if st, err := srv.syncFeed(ctx, "rdh-advisers", "group feed", ""); err != nil || st.Status != store.GroupSyncOK {
		t.Fatalf("sync = %+v, %v", st, err)
	}
	proclogtest.Capture(t)
	fs := &readsFailStore{Store: srv.store}
	srv.store = fs
	srv.forgetRoles()
	if rec := membersGet(srv.MembersHandler(), "/v1/groups/coordinators/members", digestToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("members before the outage = %d %s", rec.Code, rec.Body)
	}
	// A partial failure: only the role assignments cannot be read, and the
	// rest of the database works, so nothing else stops a sync or a code.
	// A code asked for a minute inside the ceiling, while the copy may still
	// be decided from, is entered at the ceiling.
	fs.fail(readAssignments)
	clock = clock.Add(outageCeiling - time.Minute)
	waiting := newClient(t, srv.Handler())
	sender.reset()
	waiting.postForm("/request", url.Values{"email": {"amy@example.com"}, "rd": {openHostRD}})
	code := sender.code()
	if code == "" {
		t.Fatal("no code inside the ceiling")
	}
	clock = clock.Add(time.Minute)
	if !srv.rolesUnavailable(ctx) {
		t.Fatal("rolesUnavailable is false past the ceiling")
	}
	if rec := membersGet(srv.MembersHandler(), "/v1/groups/coordinators/members", digestToken, nil); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("members past the ceiling = %d %s, want 503", rec.Code, rec.Body)
	}
	sender.reset()
	if rec := newClient(t, srv.Handler()).postForm("/request", url.Values{"email": {"amy@example.com"}, "rd": {openHostRD}}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("a code request past the ceiling = %d, want 503", rec.Code)
	}
	if rec := waiting.postForm("/resend-code", url.Values{}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("a resend past the ceiling = %d, want 503", rec.Code)
	}
	if rec := waiting.postForm("/verify-code", url.Values{"code": {code}}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("a code entered past the ceiling = %d, want 503", rec.Code)
	}
	sender.mu.Lock()
	sent := sender.last
	sender.mu.Unlock()
	if sent != nil {
		t.Error("a code was sent past the ceiling")
	}
	if st, _ := srv.syncFeed(ctx, "rdh-advisers", "group feed", ""); st.Status == store.GroupSyncOK {
		t.Errorf("feed sync past the ceiling = %+v, want a failure", st)
	}
	if got := members(t, srv); !reflect.DeepEqual(got, []string{"amy@example.com"}) {
		t.Errorf("feed members = %v, want them kept", got)
	}

	fs.recover()
	if rec := waiting.postForm("/verify-code", url.Values{"code": {code}}); rec.Code != http.StatusFound {
		t.Errorf("the code after the recovery = %d, want it to sign in (it was spent in the outage)", rec.Code)
	}
}

// A passkey sign-in past the ceiling is answered 503 and starts no session,
// as before the role data has ever been read; once a read succeeds, the same
// passkey signs in.
func TestOutageCeilingRefusesPasskeySignIn(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	a, _ := addPasskeyFromPage(t, srv, sender, "user@example.com")
	clock := time.Now().Truncate(time.Second)
	srv.now = func() time.Time { return clock }
	srv.forgetRoles()
	srv.roleData(context.Background())
	proclogtest.Capture(t)
	fs := &readsFailStore{Store: srv.store}
	srv.store = fs
	fs.fail(readAssignments)
	clock = clock.Add(outageCeiling)
	before := liveCount(srv, "user@example.com")
	if _, rec := passkeySignIn(t, srv, a, ""); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("a passkey sign-in past the ceiling = %d, want 503", rec.Code)
	}
	if n := liveCount(srv, "user@example.com"); n != before {
		t.Errorf("a passkey sign-in past the ceiling started a session: %d, then %d", before, n)
	}
	fs.recover()
	if _, rec := passkeySignIn(t, srv, a, ""); rec.Code != http.StatusSeeOther && rec.Code != http.StatusFound {
		t.Errorf("a passkey sign-in after the recovery = %d", rec.Code)
	}
}
