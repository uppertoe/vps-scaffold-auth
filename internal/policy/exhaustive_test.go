package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The exhaustive test runs Decide over every combination of reader, grants,
// guard and role data, and holds each decision to the invariants the
// documentation states (docs/security-assumptions.md), with a short
// reference table below for the cases the invariants leave open.

const testManifest = "lab\tuser\tUser\tlab.example.com\n" +
	"lab\teditor\tEditor\tlab.example.com\n" +
	"lab\temergency\tEmergency\tlab.example.com\n" +
	"@card-role\tlab\temergency\n" +
	"other\tuser\tUser\tother.example.com\n"

func testManifestParsed(t testing.TB) roles.Manifest {
	t.Helper()
	m := roles.ParseManifest(strings.NewReader(testManifest), "example.com", func(f string, a ...any) { t.Fatalf(f, a...) })
	if !m.Has("lab", "editor") || !m.CardRole("lab", "emergency") || !m.Has("other", "user") {
		t.Fatal("the test manifest did not parse as intended")
	}
	return m
}

var (
	testNow     = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	clientAddr  = netip.MustParseAddr("10.1.2.3")  // inside the network ward
	outsideAddr = netip.MustParseAddr("192.0.2.7") // outside it
	networks    = map[string][]netip.Prefix{"ward": {netip.MustParsePrefix("10.0.0.0/8")}}
	domains     = map[string][]string{"staffgroup": {"staff.example", "outside.example"}}
)

// testReader is one of the nine readers.
type testReader struct {
	name string
	r    Reader
}

func testReaders() []testReader {
	card := func(app, role string, active bool) *CardState {
		return &CardState{App: app, Role: role, Active: active}
	}
	return []testReader{
		{"no session", Reader{Kind: NoSession}},
		{"staff", Reader{Kind: Staff, Email: "sam@staff.example", Groups: "user,team,senior"}},
		{"administrator", Reader{Kind: Staff, Email: "ada@staff.example", Groups: "user,admin,team,senior"}},
		{"member", Reader{Kind: Member, Email: "mo@outside.example", Groups: "guest,team,senior"}},
		{"guest", Reader{Kind: Guest, Email: "gil@outside.example", Groups: "guest,team,senior"}},
		{"staff, renewed in this request", Reader{Kind: Staff, Email: "sam@staff.example", Groups: "user,team,senior", Renewed: true}},
		{"member, renewed in this request", Reader{Kind: Member, Email: "mo@outside.example", Groups: "guest,team,senior", Renewed: true}},
		{"guest, renewed in this request", Reader{Kind: Guest, Email: "gil@outside.example", Groups: "guest,team,senior", Renewed: true}},
		{"card in its app holding User", Reader{Kind: Card, Email: "Lab card 1", Card: card("lab", "user", true)}},
		{"card holding a card role", Reader{Kind: Card, Email: "Lab card 2", Card: card("lab", "emergency", true)}},
		{"card in another app", Reader{Kind: Card, Email: "Other card", Card: card("other", "user", true)}},
		{"withdrawn card", Reader{Kind: Card, Email: "Lab card 3", Card: card("lab", "user", false)}},
		{"a session of an unknown kind", Reader{Kind: Unknown, Email: "sam@staff.example", Groups: "user,team,senior"}},
		// The person-grant bit names the reader under test, so a grant naming
		// the smoke session's label is among the cases.
		{"a smoke session", Reader{Kind: Smoke, Email: "smoke:deploy"}},
		{"a smoke session with a staff address and groups", Reader{Kind: Smoke, Email: "sam@staff.example", Groups: "user,admin,team,senior"}},
	}
}

// The nine grants, one bit each, for the app lab. A person assignment names
// the reader under test.
const (
	gPerson = 1 << iota
	gPersonEnded
	gList
	gStaffOnlyList
	gDomain
	gNetwork
	gGuests
	gCardRole
	gRetired
	grantBits = iota
)

var grantNames = [grantBits]string{"a current person assignment of editor", "an ended person assignment of editor",
	"list team holding user", "list senior holding editor (staff only)", "a domain group holding user",
	"the client's network holding user", "guests holding user", "a person assignment of the card role",
	"a person assignment of a retired role"}

func grantsFor(mask int, email string) Grants {
	var as []store.RoleAssignment
	add := func(bit int, a store.RoleAssignment) {
		if mask&bit != 0 {
			a.App = "lab"
			as = append(as, a)
		}
	}
	add(gPerson, store.RoleAssignment{Role: "editor", Kind: store.AssignPerson, Ref: strings.ToLower(email)})
	add(gPersonEnded, store.RoleAssignment{Role: "editor", Kind: store.AssignPerson, Ref: strings.ToLower(email), Until: testNow.Add(-time.Hour)})
	add(gList, store.RoleAssignment{Role: "user", Kind: store.AssignList, Ref: "team"})
	add(gStaffOnlyList, store.RoleAssignment{Role: "editor", Kind: store.AssignList, Ref: "senior"})
	add(gDomain, store.RoleAssignment{Role: "user", Kind: store.AssignDomainGroup, Ref: "staffgroup"})
	add(gNetwork, store.RoleAssignment{Role: "user", Kind: store.AssignNetwork, Ref: "ward"})
	add(gGuests, store.RoleAssignment{Role: "user", Kind: store.AssignGuests})
	add(gCardRole, store.RoleAssignment{Role: "emergency", Kind: store.AssignPerson, Ref: strings.ToLower(email)})
	add(gRetired, store.RoleAssignment{Role: "retired", Kind: store.AssignPerson, Ref: strings.ToLower(email)})
	// As the server derives them: a list holding any role other than User
	// is staff only.
	staffOnly := map[string]bool{}
	for _, a := range as {
		if a.Kind == store.AssignList && a.Role != roles.UserRole {
			staffOnly[a.Ref] = true
		}
	}
	return Grants{Assignments: as, Domains: domains, Networks: networks, StaffOnly: staffOnly}
}

// testGuard is one of the nine guards; each runs with and without a person
// requirement.
type testGuard struct {
	name string
	g    Guard
}

func testGuards() []testGuard {
	lab := func(role string) Guard { return Guard{Named: true, App: "lab", Role: role, Host: "lab.example.com"} }
	var out []testGuard
	for _, tg := range []testGuard{
		{"no app", Guard{Host: "lab.example.com"}},
		{"User", lab("")},
		{"another ordinary role", lab("editor")},
		{"a card role", lab("emergency")},
		{"an undeclared role", lab("nope")},
		{"an undeclared app", Guard{Named: true, App: "ghost", Host: "lab.example.com"}},
		{"the wrong host", Guard{Named: true, App: "lab", Host: "other.example.com"}},
		{"a dot segment", func() Guard { g := lab(""); g.DotSegment = true; return g }()},
		{"X-Auth-Policy", func() Guard { g := lab(""); g.OlderGuard = true; return g }()},
	} {
		out = append(out, tg)
		p := tg
		p.name += ", person only"
		p.g.Person = true
		out = append(out, p)
	}
	return out
}

// addrs are the client addresses, inside the network and outside it.
var addrs = []netip.Addr{clientAddr, outsideAddr}

func describe(rd testReader, addr netip.Addr, mask int, tg testGuard, unavailable bool) string {
	var gs []string
	for b := range grantBits {
		if mask&(1<<b) != 0 {
			gs = append(gs, grantNames[b])
		}
	}
	if len(gs) == 0 {
		gs = []string{"no grants"}
	}
	data := "available"
	if unavailable {
		data = "unavailable"
	}
	return fmt.Sprintf("%s at %s; %s; guard %s; role data %s", rd.name, addr, strings.Join(gs, ", "), tg.name, data)
}

// guardAllowed is whether the manifest allows the guard: a declared app and
// role, one of the app's hosts, no dot segment and no older guard.
func guardAllowed(m roles.Manifest, g Guard) bool {
	role := g.Role
	if role == "" {
		role = roles.UserRole
	}
	return g.Named && !g.OlderGuard && !g.DotSegment && m.Has(g.App, role) && m.Apps[g.App].ServesHost(g.Host)
}

// TestDecideExhaustively holds every decision to the stated invariants:
//
//   - unavailable role data never admits;
//   - a session of an unknown kind is refused at every guard, whatever the
//     role data, and never decided as a request with no session;
//   - a smoke session is refused at every guard, whatever the grants, the
//     network or the role data, with no refusal line and no recheck;
//   - an admission names a declared app and role, on one of the app's hosts,
//     with no dot segment and no older guard: an undeclared app or role is
//     never admitted;
//   - Remote-Roles holds only roles the manifest declares for the app, and
//     they satisfy the guard;
//   - a person guard admits only a person, never a network or a card, and
//     the client's network changes nothing there;
//   - a network never confers a person: a network admission names nobody,
//     and admits only a client inside the network;
//   - a request with no session is admitted only by a network;
//   - a card is admitted as a card only in its own app and while active;
//     elsewhere it is admitted, if at all, as a network, naming nobody;
//   - a card role reaches Remote-Roles only for a card;
//   - an outsider (a guest or a member) never holds a role above User
//     through guests, a list (a staff-only one included) or the network,
//     and a guest never matches a domain; a member whose address is at a
//     role-holding domain is staff (G33) and holds the domain's roles until
//     renewal re-tiers the session (see R01, finding F2); a person assignment naming its own address is honoured
//     whatever the session's kind, by the owner's decision of 7 December
//     2026 (see TestPersonAssignmentAppliesToAGuestSession);
//   - adding a grant never turns an admission into a refusal;
//   - a refusal that a fresh read of the groups could change is flagged only
//     for a person or a guest refused by role, and never for a session
//     renewed in this request.
func TestDecideExhaustively(t *testing.T) {
	m := testManifestParsed(t)
	readers, guards := testReaders(), testGuards()
	start := time.Now()
	n := 0
	for _, rd := range readers {
		for _, addr := range addrs {
			for _, tg := range guards {
				for _, unavailable := range []bool{false, true} {
					var admitted [1 << grantBits]bool
					for mask := range 1 << grantBits {
						in := Input{Now: testNow, RoleDataUnavailable: unavailable, Guard: tg.g, Manifest: m, Grants: grantsFor(mask, rd.r.Email)}
						in.Reader = rd.r
						in.Reader.Addr = addr
						d := Decide(in)
						n++
						admitted[mask] = d.Outcome == Allow
						if msg := violation(m, in, d); msg != "" {
							t.Fatalf("%s: %s: %+v", describe(rd, addr, mask, tg, unavailable), msg, d)
						}
						if tg.g.Person && mask&gNetwork != 0 {
							in.Grants = grantsFor(mask&^gNetwork, rd.r.Email)
							if w := Decide(in); !sameDecision(w, d) {
								t.Fatalf("%s: at a person guard the network changed the decision: %+v without it, %+v with it", describe(rd, addr, mask, tg, unavailable), w, d)
							}
						}
					}
					for mask := range 1 << grantBits {
						for b := range grantBits {
							if more := mask | 1<<b; admitted[mask] && !admitted[more] {
								t.Fatalf("%s: adding %s refuses an admission", describe(rd, addr, mask, tg, unavailable), grantNames[b])
							}
						}
					}
				}
			}
		}
	}
	if want := len(readers) * len(addrs) * (1 << grantBits) * len(guards) * 2; n != want {
		t.Fatalf("ran %d cases, want %d", n, want)
	}
	t.Logf("%d cases in %v", n, time.Since(start).Round(time.Millisecond))
}

func sameDecision(a, b Decision) bool {
	return a.Outcome == b.Outcome && a.Reason == b.Reason && a.User == b.User && slices.Equal(a.Roles, b.Roles) &&
		a.Reader == b.Reader && a.MayRecheck == b.MayRecheck && a.Groups == b.Groups && slices.Equal(a.Refusals, b.Refusals)
}

// violation is the first invariant d breaks, or "".
func violation(m roles.Manifest, in Input, d Decision) string {
	g, rd := in.Guard, in.Reader
	if rd.Kind == Unknown && (d.Outcome != Denied || d.Reason != ReasonUnknownKind || len(d.Refusals) > 0) {
		return "a session of an unknown kind is not refused as one"
	}
	if rd.Kind == Smoke && (d.Outcome != Denied || d.Reason != ReasonSmoke || len(d.Refusals) > 0 || d.MayRecheck) {
		return "a smoke session is not refused as one"
	}
	if d.MayRecheck && (d.Outcome != Denied || d.Reason != ReasonNoRole || !(rd.Kind == Staff || rd.Kind == Member || rd.Kind == Guest) || rd.Renewed) {
		return "a recheck is offered for a refusal it cannot change"
	}
	if d.Outcome != Allow {
		if d.User != "" || len(d.Roles) > 0 || d.Reader != "" {
			return "a refusal carries an identity"
		}
		if rd.Kind == NoSession && (d.Outcome == Denied || d.Outcome == DeniedPersonOnly) {
			return "a request with no session is refused rather than sent to sign in"
		}
		if rd.Kind != NoSession && d.Outcome == SignIn {
			return "a session is sent to sign in by the admission step"
		}
		return ""
	}
	switch {
	case in.RoleDataUnavailable:
		return "unavailable role data admitted"
	case !guardAllowed(m, g):
		return "a guard the manifest does not allow admitted"
	case len(d.Roles) == 0 || !roles.Admits(m.Apps[g.App], d.Roles, d.Role):
		return "the roles sent do not satisfy the guard"
	case d.App != g.App:
		return "the admission names another app"
	}
	for _, r := range d.Roles {
		if !m.Has(g.App, r) {
			return "an undeclared role is sent"
		}
		if m.CardRole(g.App, r) && d.Reader != ReaderCard {
			return "a card role is sent for a reader that is not a card"
		}
	}
	switch d.Reader {
	case ReaderNetwork:
		if d.User != "" {
			return "a network admission names someone"
		}
		if g.Person {
			return "a person guard admitted a network"
		}
		if rd.Kind != NoSession && rd.Kind != Card {
			return "a person's session was admitted as a network"
		}
		if !networks["ward"][0].Contains(rd.Addr) {
			return "a client outside the network was admitted as the network"
		}
		if d.Reason != ReasonNetwork || !slices.Equal(d.Roles, []string{roles.UserRole}) {
			return "a network admission holds more than User"
		}
	case ReaderCard:
		if rd.Kind != Card || rd.Card == nil || !rd.Card.Active || rd.Card.App != g.App {
			return "a card is admitted as a card outside its own app, or withdrawn"
		}
		if g.Person {
			return "a person guard admitted a card"
		}
		if d.User != rd.Email || !slices.Equal(d.Roles, []string{rd.Card.Role}) {
			return "a card holds other than its card's one role"
		}
	case ReaderPerson:
		if rd.Kind == NoSession || rd.Kind == Card {
			return "a request that is not a person's was admitted as a person"
		}
		if d.User != rd.Email || d.Reason != ReasonRole {
			return "a person's admission does not name them"
		}
		if (rd.Kind == Guest || rd.Kind == Member) && !slices.Equal(d.Roles, []string{roles.UserRole}) {
			// Only a current person assignment naming the outsider's own
			// address gives a guest or a member more than User: never a
			// staff-only list.
			for _, r := range d.Roles {
				if r != roles.UserRole && !personAssignmentGives(in, r) {
					return "a guest or member holds a role above User"
				}
			}
		}
	default:
		return "an admission names no reader"
	}
	return ""
}

// personAssignmentGives reports whether a current person assignment naming
// the reader gives role.
func personAssignmentGives(in Input, role string) bool {
	for _, a := range in.Grants.Assignments {
		if a.Kind == store.AssignPerson && a.Role == role && a.Ref == strings.ToLower(in.Reader.Email) && (a.Until.IsZero() || in.Now.Before(a.Until)) {
			return true
		}
	}
	return false
}

// The reference table: cases the invariants leave open, decided as the
// documentation describes them.
func TestDecideReferenceTable(t *testing.T) {
	m := testManifestParsed(t)
	readers := map[string]Reader{}
	for _, rd := range testReaders() {
		r := rd.r
		r.Addr = clientAddr
		readers[rd.name] = r
	}
	guards := map[string]Guard{}
	for _, tg := range testGuards() {
		guards[tg.name] = tg.g
	}
	for _, tc := range []struct {
		reader, guard string
		grants        int
		want          Outcome
		reason        string
		as            string   // Remote-Reader for an admission
		roles         []string // Remote-Roles for an admission
		recheck       bool
	}{
		{"staff", "User", gDomain, Allow, ReasonRole, ReaderPerson, []string{"user"}, false},
		{"staff", "User", 0, Denied, ReasonNoRole, "", nil, true},
		{"staff", "another ordinary role", gStaffOnlyList, Allow, ReasonRole, ReaderPerson, []string{"editor"}, false},
		{"staff", "a card role", gPerson, Allow, ReasonRole, ReaderPerson, []string{"editor"}, false},
		{"staff", "a card role", gCardRole, Denied, ReasonNoRole, "", nil, true},
		{"staff", "User", gRetired | gPersonEnded, Denied, ReasonNoRole, "", nil, true},
		{"staff", "User", gNetwork, Allow, ReasonRole, ReaderPerson, []string{"user"}, false},
		{"staff", "User, person only", gNetwork, Denied, ReasonNoRole, "", nil, true},
		{"staff", "no app", gDomain, Denied, ReasonNoApp, "", nil, false},
		{"staff", "a dot segment", gDomain, Denied, ReasonDotSegment, "", nil, false},
		{"staff", "X-Auth-Policy", gDomain, Denied, ReasonGuard, "", nil, false},
		{"member", "User", gList, Allow, ReasonRole, ReaderPerson, []string{"user"}, false},
		{"member", "another ordinary role", gStaffOnlyList, Denied, ReasonNoRole, "", nil, true},
		{"guest", "User", gDomain, Denied, ReasonNoRole, "", nil, true},
		{"guest", "User", gGuests, Allow, ReasonRole, ReaderPerson, []string{"user"}, false},
		{"guest", "another ordinary role", gStaffOnlyList | gList, Denied, ReasonNoRole, "", nil, true},
		{"no session", "User", gNetwork, Allow, ReasonNetwork, ReaderNetwork, []string{"user"}, false},
		{"no session", "User", gGuests | gDomain | gList | gPerson, SignIn, ReasonSignIn, "", nil, false},
		{"no session", "User, person only", gNetwork, SignIn, ReasonSignIn, "", nil, false},
		{"no session", "an undeclared role", gNetwork, SignIn, ReasonGuard, "", nil, false},
		{"no session", "a dot segment", gNetwork, SignIn, ReasonDotSegment, "", nil, false},
		{"no session", "no app", gNetwork, SignIn, ReasonSignIn, "", nil, false},
		{"card in its app holding User", "User", gNetwork, Allow, ReasonRole, ReaderCard, []string{"user"}, false},
		{"card in its app holding User", "User", 0, Allow, ReasonRole, ReaderCard, []string{"user"}, false},
		{"card in its app holding User", "another ordinary role", gNetwork, Denied, ReasonNoRole, "", nil, false},
		{"card in its app holding User", "User, person only", gDomain, DeniedPersonOnly, ReasonPersonOnly, "", nil, false},
		{"card holding a card role", "a card role", 0, Allow, ReasonRole, ReaderCard, []string{"emergency"}, false},
		{"card holding a card role", "User", gNetwork, Denied, ReasonNoRole, "", nil, false},
		{"card in another app", "User", gNetwork, Allow, ReasonNetwork, ReaderNetwork, []string{"user"}, false},
		{"card in another app", "User", gDomain | gGuests | gList, Denied, ReasonNoRole, "", nil, false},
		{"card in another app", "an undeclared role", gNetwork, Denied, ReasonGuard, "", nil, false},
		{"withdrawn card", "User", gNetwork, Allow, ReasonNetwork, ReaderNetwork, []string{"user"}, false},
		{"withdrawn card", "User", 0, Denied, ReasonNoRole, "", nil, false},
	} {
		rd := readers[tc.reader]
		in := Input{Now: testNow, Guard: guards[tc.guard], Reader: rd, Manifest: m, Grants: grantsFor(tc.grants, rd.Email)}
		d := Decide(in)
		if d.Outcome != tc.want || d.Reason != tc.reason || d.Reader != tc.as || !slices.Equal(d.Roles, tc.roles) || d.MayRecheck != tc.recheck {
			t.Errorf("%s at %s with grants %b: %v %q %q %v recheck %v, want %v %q %q %v recheck %v", tc.reader, tc.guard, tc.grants,
				d.Outcome, d.Reason, d.Reader, d.Roles, d.MayRecheck, tc.want, tc.reason, tc.as, tc.roles, tc.recheck)
		}
	}
}

// A card in another app at a guard the manifest does not allow is logged
// twice: once as its network is tried, and once as its session is refused,
// as /verify logged it before Decide.
func TestDecideRefusalsInOrder(t *testing.T) {
	m := testManifestParsed(t)
	for _, tc := range []struct {
		reader Reader
		guard  Guard
		want   []Refusal
	}{
		{Reader{Kind: Card, Email: "c", Card: &CardState{App: "other", Role: "user", Active: true}}, Guard{Named: true, App: "lab", Role: "nope", Host: "lab.example.com"},
			[]Refusal{{RefusedGuard, "not in the app roles manifest"}, {RefusedGuard, "not in the app roles manifest"}}},
		{Reader{Kind: Staff, Email: "s@staff.example"}, Guard{Host: "lab.example.com"}, []Refusal{{Kind: RefusedNoApp}}},
		{Reader{Kind: Staff, Email: "s@staff.example"}, Guard{Named: true, App: "lab", Host: "lab.example.com"}, []Refusal{{Kind: RefusedRole}}},
		{Reader{Kind: NoSession}, Guard{Named: true, App: "lab", Host: "lab.example.com", DotSegment: true}, []Refusal{{RefusedGuard, ProblemDotSegment}}},
		{Reader{Kind: Card, Email: "c", Card: &CardState{App: "lab", Role: "user", Active: true}}, Guard{Named: true, App: "lab", Host: "lab.example.com", Person: true},
			[]Refusal{{Kind: RefusedPersonOnly}}},
	} {
		d := Decide(Input{Now: testNow, Guard: tc.guard, Reader: tc.reader, Manifest: m, Grants: grantsFor(0, tc.reader.Email)})
		if !slices.Equal(d.Refusals, tc.want) {
			t.Errorf("%+v at %+v: refusals %+v, want %+v", tc.reader, tc.guard, d.Refusals, tc.want)
		}
	}
}

// A withdrawn card's session is never admitted as a card, even in its own
// app inside a network that holds User: it is admitted there as the network,
// naming nobody. Before Decide, /verify did not check the card's status at
// this step and would have admitted it as the card; withdrawing a card ends
// its sessions under the same lock, so the case could not arise.
func TestWithdrawnCardIsNeverAdmittedAsACard(t *testing.T) {
	m := testManifestParsed(t)
	rd := Reader{Kind: Card, Email: "Lab card 3", Addr: clientAddr, Card: &CardState{App: "lab", Role: "user", Active: false}}
	guard := Guard{Named: true, App: "lab", Host: "lab.example.com"}
	d := Decide(Input{Now: testNow, Guard: guard, Reader: rd, Manifest: m, Grants: grantsFor(gNetwork, rd.Email)})
	if d.Outcome != Allow || d.Reader != ReaderNetwork || d.User != "" {
		t.Errorf("withdrawn card in a network = %v as %q naming %q, want a network admission naming nobody", d.Outcome, d.Reader, d.User)
	}
	rd.Card.Active = true
	if d := Decide(Input{Now: testNow, Guard: guard, Reader: rd, Manifest: m, Grants: grantsFor(gNetwork, rd.Email)}); d.Reader != ReaderCard {
		t.Errorf("active card in its app = %q, want card", d.Reader)
	}
}

// A person assignment naming an address applies to that person even while
// their session is a guest's (owner's decision, 7 December 2026; G8). A
// guest session that is live when the assignment is made stays a guest's,
// and is admitted by the assignment from its next request; through guests,
// a list or a network, a guest still holds no more than User.
func TestPersonAssignmentAppliesToAGuestSession(t *testing.T) {
	m := testManifestParsed(t)
	rd := Reader{Kind: Guest, Email: "gil@outside.example", Groups: "guest", Addr: clientAddr}
	d := Decide(Input{Now: testNow, Guard: Guard{Named: true, App: "lab", Role: "editor", Host: "lab.example.com"}, Reader: rd, Manifest: m, Grants: grantsFor(gPerson, rd.Email)})
	if d.Outcome != Allow || !slices.Equal(d.Roles, []string{"editor"}) {
		t.Errorf("guest with a person assignment of editor = %v %v, want admitted as editor", d.Outcome, d.Roles)
	}
	d = Decide(Input{Now: testNow, Guard: Guard{Named: true, App: "lab", Role: "editor", Host: "lab.example.com"}, Reader: rd, Manifest: m, Grants: grantsFor(gGuests|gNetwork|gList, rd.Email)})
	if d.Outcome == Allow {
		t.Errorf("guest without a person assignment admitted as %v", d.Roles)
	}
}
