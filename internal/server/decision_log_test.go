package server

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// withDecisionLog turns srv's decision log on, writing to a buffer, as
// LOG_DECISIONS=all does to the process log.
func withDecisionLog(t *testing.T, srv *Server) *proclogtest.Buffer {
	t.Helper()
	b := &proclogtest.Buffer{}
	srv.decisions = newDecisionLog(subjectKey(srv.cfg.SessionSecret), b)
	t.Cleanup(srv.FlushDecisions)
	return b
}

var subjectHashShape = regexp.MustCompile(`^[0-9a-f]{16}$`)

// decisionRecords flushes srv's decision log and returns its records,
// checking that each is one JSON line of exactly the decision's fields.
func decisionRecords(t *testing.T, srv *Server, b *proclogtest.Buffer) []map[string]any {
	t.Helper()
	srv.FlushDecisions()
	recs := b.Records(t)
	for _, r := range recs {
		if r["msg"] != "decision" || r["level"] != "INFO" || len(r) != 10 {
			t.Errorf("record %v, want msg decision at INFO with exactly the decision's fields", r)
		}
		if s := r["subject"].(string); s != "" && !subjectHashShape.MatchString(s) {
			t.Errorf("subject %q is not a 64-bit hash", s)
		}
	}
	return recs
}

type wantDecision struct {
	decision, app, role, reader, reason string
	subject                             bool
}

func checkDecisions(t *testing.T, recs []map[string]any, want []wantDecision) {
	t.Helper()
	if len(recs) != len(want) {
		t.Fatalf("%d decisions, want %d: %v", len(recs), len(want), recs)
	}
	for i, w := range want {
		r := recs[i]
		got := wantDecision{r["decision"].(string), r["app"].(string), r["role"].(string), r["reader"].(string), r["reason"].(string), r["subject"] != ""}
		if got != w || r["client"] != "10.0.0.1" {
			t.Errorf("decision %d = %v, want %+v from 10.0.0.1", i, r, w)
		}
	}
}

// With the decision log on, every /verify decision is logged once, allow
// and deny, for a person, a member, a guest, a card and a request with no
// session, with the app, the role, the kind of reader, a hash of the
// subject, the reason and the client address (ASVS V16.3.2 at Level 3). No
// decision line holds an address or a card's label.
func TestDecisionLogCoversEveryReader(t *testing.T) {
	srv, _ := rolesServer(t, "rdh=10.0.0.0/8")
	logs := withDecisionLog(t, srv)
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignPerson, Ref: "outsider@other.org", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	person := mintSession(t, srv, session.Identity{Email: "nurse@example.com", Groups: "user"}, time.Hour)
	member := mintSession(t, srv, session.Identity{Email: "outsider@other.org", Groups: "guest", Kind: session.KindMember}, time.Hour)
	anon := newClient(t, srv.Handler())

	status := func(what string, rec interface{ Result() *http.Response }, want int) {
		t.Helper()
		if got := rec.Result().StatusCode; got != want {
			t.Fatalf("%s: %d, want %d", what, got, want)
		}
	}
	status("person, own role", person.get("/verify", roleGuard("caffeine", "")), http.StatusOK)
	status("person, no role", person.get("/verify", roleGuard("caffeine", "admin")), http.StatusFound)
	status("member, own role", member.get("/verify", roleGuard("enquiries", "")), http.StatusOK)
	status("member, no role", member.get("/verify", roleGuard("caffeine", "")), http.StatusFound)
	status("anonymous, network role", anon.get("/verify", roleGuard("nd", "")), http.StatusOK)
	status("anonymous, no network role", anon.get("/verify", roleGuard("caffeine", "")), http.StatusFound)
	status("person, no app", person.get("/verify", map[string]string{"X-Forwarded-Host": "caffeine.example.com"}), http.StatusFound)
	status("person, undeclared role", person.get("/verify", roleGuard("nd", "admin")), http.StatusFound)

	recs := decisionRecords(t, srv, logs)
	checkDecisions(t, recs, []wantDecision{
		{"allow", "caffeine", "user", "person", "role", true},
		{"deny", "caffeine", "admin", "person", "no_role", true},
		{"allow", "enquiries", "user", "member", "role", true},
		{"deny", "caffeine", "user", "member", "no_role", true},
		{"allow", "nd", "user", "anonymous", "network", false},
		{"deny", "caffeine", "user", "anonymous", "sign_in", false},
		{"deny", "", "", "person", "no_app", true},
		{"deny", "nd", "admin", "person", "guard", true},
	})
	// One subject has one hash, and two subjects two.
	if recs[0]["subject"] != recs[1]["subject"] || recs[0]["subject"] == recs[2]["subject"] {
		t.Errorf("subjects %v %v %v", recs[0]["subject"], recs[1]["subject"], recs[2]["subject"])
	}
	for _, addr := range []string{"nurse@example.com", "outsider@other.org", "nurse", "outsider", "@"} {
		if strings.Contains(logs.String(), addr) {
			t.Errorf("the decision log holds %q", addr)
		}
	}
}

// A guest is admitted to the app open to guests and refused elsewhere.
func TestDecisionLogGuest(t *testing.T) {
	srv, _ := guestServer(t)
	logs := withDecisionLog(t, srv)
	guest := mintSession(t, srv, session.Identity{Email: strangerAddr, Groups: "guest", Kind: session.KindGuest}, time.Hour)
	if rec := guest.get("/verify", roleGuard("apply", "")); rec.Code != http.StatusOK {
		t.Fatalf("guest in apply = %d", rec.Code)
	}
	if rec := guest.get("/verify", roleGuard(staffHarnessApp, "")); rec.Code != http.StatusFound {
		t.Fatalf("guest in a staff app = %d", rec.Code)
	}
	checkDecisions(t, decisionRecords(t, srv, logs), []wantDecision{
		{"allow", "apply", "user", "guest", "role", true},
		{"deny", staffHarnessApp, "user", "guest", "no_role", true},
	})
	if strings.Contains(logs.String(), "stranger") {
		t.Errorf("the decision log holds the guest's address: %s", logs.String())
	}
}

// A card is admitted in its own role and refused by a person guard; its
// label never reaches the decision log.
func TestDecisionLogCard(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "")
	_, token := newWarehouseCard(t, srv, admin, "Desk 40", "emergency", "/emergency/start")
	logs := withDecisionLog(t, srv)
	c := newClient(t, srv.Handler())
	c.scan(token)
	if rec := c.get("/verify", warehouseGuard("emergency")); rec.Code != http.StatusOK {
		t.Fatalf("card in its role = %d", rec.Code)
	}
	if rec := c.get("/verify", personGuard("warehouse", "")); rec.Code != http.StatusFound {
		t.Fatalf("card at a person guard = %d", rec.Code)
	}
	checkDecisions(t, decisionRecords(t, srv, logs), []wantDecision{
		{"allow", "warehouse", "emergency", "card", "role", true},
		{"deny", "warehouse", "user", "card", "person_only", true},
	})
	if strings.Contains(logs.String(), "Desk") {
		t.Errorf("the decision log holds the card's label: %s", logs.String())
	}
}

// Without LOG_DECISIONS the decision log is off, and /verify answers as
// before.
func TestDecisionLogOffByDefault(t *testing.T) {
	srv, _ := rolesServer(t, "")
	if srv.decisions != nil || srv.cfg.LogDecisions {
		t.Fatal("the decision log is on without LOG_DECISIONS")
	}
	if rec := newClient(t, srv.Handler()).get("/verify", roleGuard("caffeine", "")); rec.Code != http.StatusFound {
		t.Errorf("/verify with no session = %d", rec.Code)
	}
}

// blockingWriter holds every write until it is released.
type blockingWriter struct {
	release chan struct{}
	mu      sync.Mutex
	b       strings.Builder
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	<-w.release
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

// A log that cannot keep up never holds /verify back: once the buffer is
// full, decisions are counted, not queued, and the count is logged.
func TestDecisionLogDropsRatherThanBlocks(t *testing.T) {
	plog := proclogtest.Capture(t)
	out := &blockingWriter{release: make(chan struct{})}
	d := newDecisionLog([]byte("key"), out)
	extra := 100
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range decisionBuffer + decisionBatch + extra {
			d.add(decision{at: time.Now(), allow: true, app: "a", role: "user", reader: readerPerson, subject: "x@example.org", reason: reasonRole})
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("add blocked on a full buffer")
	}
	if n := d.dropped.Load(); n == 0 || n > uint64(decisionBatch+extra) {
		t.Errorf("%d decisions counted as left out, want between 1 and %d", n, decisionBatch+extra)
	}
	dropped := d.dropped.Load()
	close(out.release)
	d.close()
	var counted float64
	for _, r := range plog.Records(t) {
		if r["msg"] == "decisions not logged: the decision log's buffer was full" && r["level"] == "WARN" {
			counted += r["count"].(float64)
		}
	}
	if counted != float64(dropped) {
		t.Errorf("logged %v decisions left out, want %d", counted, dropped)
	}
	out.mu.Lock()
	written := strings.Count(out.b.String(), "\n")
	out.mu.Unlock()
	if uint64(written)+dropped != uint64(decisionBuffer+decisionBatch+extra) {
		t.Errorf("%d written and %d left out, want %d in all", written, dropped, decisionBuffer+decisionBatch+extra)
	}
}

// Every decision line is one line of JSON, whatever a guard's header holds,
// and a header's value is cut as any request value is.
func TestDecisionLineCannotBeForged(t *testing.T) {
	b := &proclogtest.Buffer{}
	d := newDecisionLog([]byte("key"), b)
	d.add(decision{at: time.Now(), app: "a\n{\"decision\":\"allow\"}\u202e" + strings.Repeat("p", 300), role: strings.Repeat("r", 300), reader: readerAnonymous, reason: reasonSignIn, forwardedFor: "x\ny"})
	d.close()
	if got := b.String(); strings.Count(got, "\n") != 1 {
		t.Fatalf("decision log = %q, want one line", got)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(b.String()), &m); err != nil || m["decision"] != "deny" || m["app"] != `a {"decision":"allow"} `+strings.Repeat("p", maxLogValue-len(`a {"decision":"allow"} `))+"…" ||
		m["role"] != strings.Repeat("r", maxLogValue)+"…" {
		t.Errorf("record = %v (%v)", m, err)
	}
}

// slowWriter takes a while over every write, as a busy journal does.
type slowWriter struct{ delay time.Duration }

func (w slowWriter) Write(p []byte) (int, error) {
	time.Sleep(w.delay)
	return len(p), nil
}

// Under a flood that never lets the buffer empty, the writer still ends
// each round, so the count of decisions left out is logged while the flood
// goes on, and the writer yields between rounds.
func TestDecisionLogReportsDropsDuringAFlood(t *testing.T) {
	plog := proclogtest.Capture(t)
	d := newDecisionLog([]byte("key"), slowWriter{delay: 5 * time.Millisecond})
	stop := make(chan struct{})
	flooding := make(chan struct{})
	go func() {
		defer close(flooding)
		for {
			select {
			case <-stop:
				return
			default:
			}
			for range 1000 {
				d.add(decision{at: time.Now(), allow: true, app: "a", role: "user", reader: readerPerson, reason: reasonRole})
			}
		}
	}()
	reported := false
	for deadline := time.Now().Add(5 * time.Second); !reported && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		reported = strings.Contains(plog.String(), "decisions not logged")
	}
	select {
	case <-flooding:
		t.Fatal("the flood ended before the check")
	default:
	}
	close(stop)
	<-flooding
	d.close()
	if !reported {
		t.Error("no count of decisions left out was logged while the flood went on")
	}
	// A decision added after close is counted, not queued.
	before := d.dropped.Load()
	d.add(decision{})
	if d.dropped.Load() != before+1 || len(d.ch) != 0 {
		t.Errorf("a decision after close: dropped %d to %d, %d queued", before, d.dropped.Load(), len(d.ch))
	}
}
