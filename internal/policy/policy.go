// Package policy decides the admission step of /verify: whether a request
// that has reached its guard, with its session already looked up and
// renewed, is admitted, and as whom. Decide is a pure function: it reads no
// clock, cache or database, and writes nothing. The handler gathers the
// inputs, calls Decide and carries out the decision; a refusal that a fresh
// read of the person's groups could change is decided a second time, by an
// explicit second call (Decision.MayRecheck).
//
// Session lookup, standing and renewal are not decided here: they stay in
// the server, before the admission step.
package policy

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Guard is what the guard asked, from the headers it set.
type Guard struct {
	// Named is set when the guard sent X-Auth-App or X-Auth-Role. A guard
	// that names neither is refused.
	Named bool
	// App and Role are the trimmed X-Auth-App and X-Auth-Role; an empty
	// Role means the user role.
	App, Role string
	// Person is set by the person guard (X-Auth-Require: person), which
	// admits only a person signed in as themselves.
	Person bool
	// Host is the host the guard runs on, lower-case and without a port.
	Host string
	// DotSegment is set when the guarded path has a dot segment.
	DotSegment bool
	// OlderGuard is set when the request carries X-Auth-Policy, which only
	// an older guard sends.
	OlderGuard bool
}

// Kind is the kind of reader a request carries.
type Kind int

const (
	// NoSession is a request with no live session.
	NoSession Kind = iota
	// Staff is a person's own sign-in as staff or an administrator (a
	// session of kind "").
	Staff
	// Member is a person's own sign-in by an app role.
	Member
	// Guest is a guest's sign-in.
	Guest
	// Card is a break-glass card's session.
	Card
	// Unknown is a session of a kind the handler does not map. It is
	// refused at every guard, never decided as a request with no session.
	Unknown
	// Smoke is the deploy check's session. It is refused at every guard,
	// before any grant is read.
	Smoke
)

// CardState is the card a break-glass session was granted by, as the role
// data holds it.
type CardState struct {
	App, Role string
	Active    bool
}

// Reader is who is asking.
type Reader struct {
	Kind Kind
	// Email is the session's address, or a card's label.
	Email string
	// Groups are the session's groups, comma-separated, as the session holds
	// them.
	Groups string
	// Addr is the client address the gateway trusts.
	Addr netip.Addr
	// Card is the session's card, or nil when the role data holds none by
	// its ID.
	Card *CardState
	// Renewed is set when the session was renewed earlier in this request,
	// so its groups are already current.
	Renewed bool
}

// Grants are the role data the decision reads. Every list and group name in
// them (an assignment's Ref, a StaffOnly key, a Domains key) is in the form
// authz.CanonicalGroupName gives, as the store returns them; a session's
// groups are folded to that form before they are compared (Lists,
// withoutStaffOnly), and roles.Held then compares exactly. A name not in that
// form matches no session's list, so it gives nothing.
type Grants struct {
	Assignments []store.RoleAssignment
	Domains     map[string][]string       // domain group -> its domains
	Networks    map[string][]netip.Prefix // NETWORK_RANGES
	// StaffOnly are the lists that hold an app role other than User.
	StaffOnly map[string]bool
}

// Input is everything Decide reads.
type Input struct {
	Now time.Time
	// RoleDataUnavailable is set when the role data has never been read,
	// or is past the outage ceiling, and is not decided from.
	RoleDataUnavailable bool
	Guard               Guard
	Reader              Reader
	Manifest            roles.Manifest
	Grants              Grants
	// Workspaces are the workspace grants, read only for a @tenant app.
	Workspaces roles.Workspaces
	// Chosen is the workspace the session has chosen in the guard's app,
	// "" for none. It is a choice, never a grant: it counts only while the
	// reader is a current member of it.
	Chosen string
}

// Outcome is what the handler does.
type Outcome int

const (
	// Allow admits the request: 200 with the identity headers.
	Allow Outcome = iota
	// SignIn sends the request to sign in.
	SignIn
	// Denied sends a signed-in reader to the no-access page.
	Denied
	// DeniedPersonOnly sends a card refused by a person guard to the
	// no-access page, worded for a page that needs a sign-in.
	DeniedPersonOnly
	// Unavailable answers 503: the role data cannot be relied on.
	Unavailable
	// ChooseWorkspace sends a person who is a member of several of a
	// @tenant app's workspaces, and has chosen none of them, to the choice
	// page.
	ChooseWorkspace
)

func (o Outcome) String() string {
	return [...]string{"allow", "sign in", "denied", "denied (person only)", "unavailable", "choose workspace"}[o]
}

// The reasons a decision gives, as the decision log names them.
const (
	ReasonRole        = "role"
	ReasonNetwork     = "network"
	ReasonSignIn      = "sign_in"
	ReasonNoRole      = "no_role"
	ReasonGuard       = "guard"
	ReasonDotSegment  = "dot_segment"
	ReasonNoApp       = "no_app"
	ReasonPersonOnly  = "person_only"
	ReasonUnavailable = "unavailable"
	ReasonUnknownKind = "unknown_kind"
	ReasonSmoke       = "smoke"
	// ReasonNoWorkspace is a person who is a member of no workspace of a
	// @tenant app; ReasonChooseWorkspace one who is a member of several and
	// has chosen none.
	ReasonNoWorkspace     = "no_workspace"
	ReasonChooseWorkspace = "choose_workspace"
)

// The readers an admission names in Remote-Reader.
const (
	ReaderPerson  = "person"
	ReaderNetwork = "network"
	ReaderCard    = "card"
)

// RefusalKind is a refusal the handler logs.
type RefusalKind int

const (
	// RefusedNoApp is a guard that names no app.
	RefusedNoApp RefusalKind = iota
	// RefusedPersonOnly is a card at a person guard.
	RefusedPersonOnly
	// RefusedGuard is a guard the manifest does not allow; Problem says why.
	RefusedGuard
	// RefusedRole is a signed-in reader whose roles do not admit them.
	RefusedRole
)

// Refusal is one line of the refusal log, in the order it is written.
type Refusal struct {
	Kind    RefusalKind
	Problem string // for RefusedGuard
}

// ProblemDotSegment is the guard problem of a path with a dot segment.
const ProblemDotSegment = "the path has a dot segment"

// Decision is what the handler carries out.
type Decision struct {
	Outcome Outcome
	// Reason is the decision log's reason.
	Reason string
	// App and Role are the app and role the guard asked for, the role
	// defaulting to user.
	App, Role string
	// User is Remote-User for an admission: the session's address, a card's
	// label, or "" for a network admission.
	User string
	// Roles are Remote-Roles for an admission: the declared roles held.
	Roles []string
	// Reader is Remote-Reader for an admission.
	Reader string
	// Groups are the session's groups as decided from: a guest's or
	// member's without the lists that are staff only.
	Groups string
	// Refusals are the refusal log's lines, in order.
	Refusals []Refusal
	// MayRecheck is set on a refusal by role that a fresh read of the
	// person's groups could change: the reader is a person or a guest whose
	// session was not renewed in this request.
	MayRecheck bool
	// Tenant is, for an admission to a @tenant app, the workspace the note
	// is signed for: the one whose roles are Roles. It is "" for every
	// other decision.
	Tenant string
}

// GuardProblem is why the manifest does not allow the guard, or "" when it
// does: an older guard, an app or role the manifest does not declare, a
// host that is not one of the app's, or a path with a dot segment. It also
// returns the app and role asked for, the role defaulting to user.
func GuardProblem(m roles.Manifest, g Guard) (app, role, problem string) {
	app, role = g.App, g.Role
	if role == "" {
		role = roles.UserRole
	}
	switch {
	case g.OlderGuard:
		// Only an older guard sends a policy, and an older guard does not
		// delete a client's X-Auth-App or X-Auth-Role, so the app and role
		// on such a request may be the client's own.
		return app, role, "the guard sends X-Auth-Policy, which only an older guard sends"
	case !m.Has(app, role):
		return app, role, "not in the app roles manifest"
	case !m.Apps[app].ServesHost(g.Host):
		return app, role, "the host is not one of the app's hosts in the app roles manifest"
	case g.DotSegment:
		return app, role, ProblemDotSegment
	}
	return app, role, ""
}

// Decide decides the admission step. The order is the order of the checks
// in /verify, and each step can end the decision:
//
//  1. While the role data is unavailable, a session is answered 503, as is a
//     request with no session at a guard that names an app and does not ask
//     for a person; any other request with no session is sent to sign in.
//  2. A session at a guard that names no app is refused.
//  3. A card at a person guard is refused, worded for a person-only page.
//  4. A card outside its own app, or no longer active, is answered as an
//     anonymous visitor at its address would be: admitted only by a network
//     that holds the guarded role, with no identity.
//  5. A guard the manifest does not allow refuses a session and sends a
//     request with no session to sign in, so declared names cannot be
//     probed.
//  6. A request with no session is admitted only by a network; otherwise it
//     is sent to sign in.
//  7. At a @tenant app, a person is admitted only within one workspace
//     (inWorkspace), and a card is refused; nothing app-wide gives a role
//     there.
//  8. A session is admitted by the declared roles it holds (roles.Held and
//     roles.Admits); a guest's or member's staff-only lists are left out,
//     and at a person guard the client's network gives nothing.
func Decide(in Input) Decision {
	g, rd := in.Guard, in.Reader
	d := Decision{Groups: rd.Groups}
	d.App, d.Role, _ = GuardProblem(in.Manifest, g)

	// A session of a kind the handler does not map is refused before
	// anything else, so that it can never be decided as a request with no
	// session, which a network could admit. /verify ends such a session
	// before the admission step (knownSessionKind); this is defence in
	// depth.
	if rd.Kind == Unknown {
		return d.refuse(Denied, ReasonUnknownKind)
	}
	// The deploy check's session is refused next, before the role data,
	// the guard or any grant is looked at: no grant, network, guest rule or
	// assignment naming it can admit it, every guard gives it the same
	// answer, and the refusal writes no refusal line and offers no recheck.
	if rd.Kind == Smoke {
		return d.refuse(Denied, ReasonSmoke)
	}

	if rd.Kind == NoSession {
		if !g.Named || g.Person {
			return d.signIn()
		}
		if in.RoleDataUnavailable {
			return d.unavailable()
		}
		if d.byNetwork(in, false) {
			return d
		}
		return d.signIn()
	}

	// Defence in depth: /verify answers 503 for a session before renewal,
	// so the handler never asks Decide about a session while the role data
	// is unavailable.
	if in.RoleDataUnavailable {
		return d.unavailable()
	}
	if !g.Named {
		d.Refusals = append(d.Refusals, Refusal{Kind: RefusedNoApp})
		return d.refuse(Denied, ReasonNoApp)
	}
	if g.Person && rd.Kind == Card {
		d.Refusals = append(d.Refusals, Refusal{Kind: RefusedPersonOnly})
		return d.refuse(DeniedPersonOnly, ReasonPersonOnly)
	}
	// An active card in its own app is refused by the guard check below when
	// the guard is not allowed, which logs the problem; the network is tried
	// without a second line. A card elsewhere is logged at both steps.
	if rd.Kind == Card && !cardForGuard(in) && d.byNetwork(in, ownAppCard(in)) {
		return d
	}
	_, _, problem := GuardProblem(in.Manifest, g)
	if problem != "" {
		d.guardRefusal(problem)
		return d.refuse(Denied, "")
	}
	if rd.Kind == Guest || rd.Kind == Member {
		d.Groups = withoutStaffOnly(rd.Groups, in.Grants.StaffOnly)
	}
	if ap := in.Manifest.Apps[d.App]; ap.Tenant {
		return d.inWorkspace(in, ap)
	}
	held := heldBySession(in, d.Groups)
	if roles.Admits(in.Manifest.Apps[d.App], held, d.Role) {
		d.Outcome, d.User, d.Roles, d.Reader = Allow, rd.Email, held, ReaderPerson
		if rd.Kind == Card {
			d.Reader = ReaderCard
		}
		return d.reason(ReasonRole)
	}
	d.MayRecheck = !rd.Renewed && rd.Kind != Card
	d.Refusals = append(d.Refusals, Refusal{Kind: RefusedRole})
	return d.refuse(Denied, ReasonNoRole)
}

// inWorkspace decides a session at a @tenant app. Only a person's own
// sign-in (staff, a member or a guest) can be admitted, and only within one
// workspace they are a current member of: the one they have chosen, or
// their only one. Someone who is a member of none is refused; someone who
// is a member of several and has chosen none (or chose one they are no
// longer a member of) is sent to choose. The roles are that workspace's
// alone, and the decision's Tenant names it.
func (d *Decision) inWorkspace(in Input, ap *roles.App) Decision {
	rd := in.Reader
	if rd.Kind != Staff && rd.Kind != Member && rd.Kind != Guest {
		d.Refusals = append(d.Refusals, Refusal{Kind: RefusedRole})
		return d.refuse(Denied, ReasonNoRole)
	}
	mine := in.Workspaces.MemberOf(ap, rd.Email, in.Now)
	var ws string
	switch {
	case in.Chosen != "" && slices.Contains(mine, in.Chosen):
		ws = in.Chosen
	case len(mine) == 1:
		ws = mine[0]
	case len(mine) == 0:
		d.Refusals = append(d.Refusals, Refusal{Kind: RefusedRole})
		return d.refuse(Denied, ReasonNoWorkspace)
	default:
		d.refuse(ChooseWorkspace, ReasonChooseWorkspace)
		return *d
	}
	held := DeclaredOnly(in.Manifest, ap.Name, in.Workspaces.WorkspaceHeld(ap, rd.Email, ws, in.Now))
	if !roles.Admits(ap, held, d.Role) {
		d.Refusals = append(d.Refusals, Refusal{Kind: RefusedRole})
		return d.refuse(Denied, ReasonNoRole)
	}
	d.Outcome, d.User, d.Roles, d.Reader, d.Tenant = Allow, rd.Email, held, ReaderPerson, ws
	return d.reason(ReasonRole)
}

// cardForGuard reports whether a card's session is admitted as a card at
// the guard: its card is active and names the app the guard asks for, and
// the manifest allows the guard. A withdrawn card is never admitted as a
// card; withdrawing one ends its sessions under the same lock, so this is
// defence in depth.
func cardForGuard(in Input) bool {
	app, _, problem := GuardProblem(in.Manifest, in.Guard)
	c := in.Reader.Card
	return problem == "" && c != nil && c.Active && c.App == app
}

// ownAppCard reports whether the reader holds an active card for the app the
// guard asks for.
func ownAppCard(in Input) bool {
	c := in.Reader.Card
	return c != nil && c.Active && c.App == in.Guard.App
}

// byNetwork admits the request with no identity when a network the client
// is inside holds a role that admits it, and reports whether it did. A
// guard the manifest does not allow admits nobody, and is noted as a
// refusal unless quiet, which the caller sets when it notes the refusal
// itself.
func (d *Decision) byNetwork(in Input, quiet bool) bool {
	_, _, problem := GuardProblem(in.Manifest, in.Guard)
	if problem != "" {
		if !quiet {
			d.guardRefusal(problem)
		}
		return false
	}
	ap := in.Manifest.Apps[d.App]
	held := DeclaredOnly(in.Manifest, d.App, roles.Held(ap, roles.Subject{Addr: in.Reader.Addr}, in.Grants.Assignments, env(in)))
	if !roles.Admits(ap, held, d.Role) {
		return false
	}
	d.Outcome, d.User, d.Roles, d.Reader = Allow, "", held, ReaderNetwork
	d.reason(ReasonNetwork)
	return true
}

// heldBySession is the declared roles a session holds in the guard's app,
// with groups as its lists.
func heldBySession(in Input, groups string) []string {
	rd := in.Reader
	sub := roles.Subject{
		Session:    true,
		Email:      rd.Email,
		Guest:      rd.Kind == Guest,
		BreakGlass: rd.Kind == Card,
		Lists:      Lists(groups),
		Addr:       rd.Addr,
	}
	if in.Guard.Person {
		// A person guard admits a person by what they hold themselves: a
		// role given to the network they are inside is left out.
		sub.Addr = netip.Addr{}
	}
	if rd.Kind == Card && rd.Card != nil && rd.Card.Active {
		sub.CardApp, sub.CardRole = rd.Card.App, rd.Card.Role
	}
	return DeclaredOnly(in.Manifest, in.Guard.App, roles.Held(in.Manifest.Apps[in.Guard.App], sub, in.Grants.Assignments, env(in)))
}

func env(in Input) roles.Env {
	return roles.Env{Networks: in.Grants.Networks, Domains: in.Grants.Domains, Now: in.Now}
}

// DeclaredOnly is held without the roles the manifest no longer declares for
// app: an assignment left behind for a retired role neither admits nor is
// sent in Remote-Roles.
func DeclaredOnly(m roles.Manifest, app string, held []string) []string {
	out := held[:0:0]
	for _, r := range held {
		if m.Has(app, r) {
			out = append(out, r)
		}
	}
	return out
}

// Lists are the list groups in a session's groups: without the tier token
// (user, admin or guest), which BuildGroups never takes from a stored group,
// so a list assignment matches real membership only.
func Lists(groups string) map[string]bool {
	out := map[string]bool{}
	for _, g := range strings.Split(groups, ",") {
		// A session made before the store returned canonical names may
		// carry a list in another case; the store's assignments name it in
		// the canonical form, so the session's side is folded the same way.
		if g = authz.CanonicalGroupName(g); g != "" && !authz.IsReservedGroup(g) {
			out[g] = true
		}
	}
	return out
}

// withoutStaffOnly is an outsider's groups without the lists that have
// become staff only since the session's groups were worked out. The tier
// token stays. The groups are returned unchanged when nothing is removed.
func withoutStaffOnly(groups string, staffOnly map[string]bool) string {
	parts := strings.Split(groups, ",")
	kept := parts[:0:0]
	for _, g := range parts {
		n := authz.CanonicalGroupName(g)
		if !authz.IsReservedGroup(n) && staffOnly[n] {
			continue
		}
		kept = append(kept, g)
	}
	if len(kept) == len(parts) {
		return groups
	}
	return strings.Join(kept, ",")
}

func (d *Decision) guardRefusal(problem string) {
	d.Refusals = append(d.Refusals, Refusal{Kind: RefusedGuard, Problem: problem})
	if problem == ProblemDotSegment {
		d.reason(ReasonDotSegment)
	} else {
		d.reason(ReasonGuard)
	}
}

// reason sets the reason unless one is set already: the first reason given
// stands, as the decision log keeps the first.
func (d *Decision) reason(r string) Decision {
	if d.Reason == "" {
		d.Reason = r
	}
	return *d
}

func (d *Decision) refuse(o Outcome, r string) Decision {
	d.Outcome, d.User, d.Roles, d.Reader, d.Tenant = o, "", nil, "", ""
	if r != "" {
		d.reason(r)
	}
	return *d
}

func (d *Decision) signIn() Decision {
	d.Outcome, d.User, d.Roles, d.Reader = SignIn, "", nil, ""
	return d.reason(ReasonSignIn)
}

func (d *Decision) unavailable() Decision {
	d.Outcome = Unavailable
	return d.reason(ReasonUnavailable)
}
