package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The app-roles guard. A guard that names an app sends X-Auth-App, and the
// role its path needs in X-Auth-Role (the user role when absent), both with
// header_up so a client's copies are replaced. /verify then decides by who
// holds that role (roles.Held). A request that names no app is refused.
const (
	headerApp   = "X-Auth-App"
	headerRole  = "X-Auth-Role"
	headerRoles = "Remote-Roles"
	// headerReader says which kind of reader /verify admitted: person (a
	// session of the person's own, a guest's included), network (a request
	// admitted by a network, with nobody named, and a card answered in an app
	// that is not its own) or card (a break-glass card in its own app). The
	// static-site gates copy it to the browser as X-Reader, so that a page can
	// decide what it may keep on the device; it names nobody.
	headerReader = "Remote-Reader"
)

// roleCacheTTL is how long /verify trusts its in-memory copy of the role
// assignments, domain rules and cards before reading them again. Changes made
// through the admin pages call forgetRoles, so they apply at once.
const roleCacheTTL = 15 * time.Second

// outageCeiling is how long the gateway goes on deciding from the copy of
// the role data in memory once the database cannot be read. Past it, counted
// from the last read that succeeded, every caller of rolesUnavailable answers
// as it does before the first read, until a read succeeds again. A role,
// domain, card's role or invitation withdrawn in the database can therefore
// go unapplied for no longer than this. It is fixed, not a setting.
const outageCeiling = 15 * time.Minute

// roleState is the store's role data as /verify reads it.
type roleState struct {
	assignments []store.RoleAssignment
	domains     map[string][]string
	cards       map[int64]store.BreakGlassCode
	// invited are the addresses with an open invitation, who may sign in.
	invited map[string]bool
	// invitedRoles are the app roles with an open invitation, keyed by
	// roleKey.
	invitedRoles map[string]bool
	// staff are the domains of the domain groups that hold at least one app
	// role, in staffOrder: the order of their groups' creation (oldest
	// first), and within a group the group's own order. An address at one
	// of them is staff (knownRole).
	staff      map[string]bool
	staffOrder []string
	// domainRank orders every domain group's domains the same way, for the
	// hints a role guard gives.
	domainRank map[string]int
	// staffOnly are the lists that hold an app role other than User, which
	// are staff only (staffOnlyLists).
	staffOnly map[string]bool
	// addressForms are the staff domains whose domain groups expect an
	// address form, with the form and its group's organisation name
	// (addressFormsByDomain).
	addressForms map[string]domainForm
}

func roleKey(app, role string) string { return app + "\x00" + role }

type roleCache struct {
	mu    sync.Mutex
	at    time.Time
	state roleState
	ok    bool
	// have reports that state is a good copy: the role data has been read
	// at least once. Until then the gateway cannot tell who is staff.
	have bool
	// stale records that the copy has outlived outageCeiling, so the
	// crossing and the recovery are each logged once.
	stale bool
}

// loadAppRoles reads APP_ROLES_FILE once at start; the gateway never reads
// it again while it runs. A file that cannot be read, such as the directory
// Docker makes when a bind mount's source is missing, or that declares no
// app, is an error, and the gateway refuses to start: with no app, nobody
// would be staff or a guest, and every session but an administrator's would
// end at its next request. An empty path is refused too, as config.Load
// refuses an empty setting. Each line the parser skips, and each app it
// leaves out, is passed to skipped.
func loadAppRoles(path, domain string, skipped func(string, ...any)) (roles.Manifest, error) {
	if path == "" {
		return roles.Manifest{}, fmt.Errorf("APP_ROLES_FILE must be set: staff, members and guests are decided by the app roles")
	}
	f, err := os.Open(path)
	if err != nil {
		return roles.Manifest{}, fmt.Errorf("APP_ROLES_FILE: %w", err)
	}
	defer f.Close()
	m := roles.ParseManifest(f, domain, skipped)
	if len(m.Apps) == 0 {
		return m, fmt.Errorf("APP_ROLES_FILE: %s declares no app (is it a directory, or empty?)", path)
	}
	return m, nil
}

// warnCardRoleAssignments warns at start about each card role that still
// has assignments or open invitations: the sign that a role people held has
// been made a card role. Such assignments give nothing, and the app's page
// lists them for removal; the warning puts the change in the start log.
func (s *Server) warnCardRoleAssignments(ctx context.Context, logf func(string, ...any)) {
	as, err := s.store.ListRoleAssignments(ctx, "")
	if err != nil {
		slog.Error("app roles: reading assignments for the card-role check", "err", logErr(err))
		return
	}
	invites, err := s.store.ListInvitations(ctx)
	if err != nil {
		slog.Error("app roles: reading invitations for the card-role check", "err", logErr(err))
		return
	}
	n := map[string]int{}
	for _, a := range as {
		if s.appRoles.CardRole(a.App, a.Role) {
			n[roleKey(a.App, a.Role)]++
		}
	}
	now := s.now()
	for _, v := range invites {
		if v.Open(now) && s.appRoles.CardRole(v.App, v.Role) {
			n[roleKey(v.App, v.Role)]++
		}
	}
	for _, a := range s.appRoles.Sorted() {
		for _, r := range a.RoleOrder {
			if c := n[roleKey(a.Name, r)]; c > 0 {
				logf("WARNING: app roles: %s card role %q still has %d %s or open %s for people, groups, networks or guests. They give nothing, since only a card can hold a card role, and the app's admin page lists them for removal. If the role was ordinary before, its paths are now open to every ordinary role of the app.",
					a.Name, r, c, pluralWord(c, "assignment", "assignments"), pluralWord(c, "invitation", "invitations"))
			}
		}
	}
}

// logCardRoles says at start which paths each card role guards. A path
// guarded by a card role admits every ordinary role of its app too, so a role
// that was ordinary and is now kept for cards opens its paths to every User
// holder and User card; this line puts such a change in the start log.
func logCardRoles(m roles.Manifest, logf func(string, ...any)) {
	for _, a := range m.Sorted() {
		for _, r := range a.RoleOrder {
			if !a.CardRole(r) {
				continue
			}
			var pats []string
			for _, p := range a.PathsFor(r) {
				pats = append(pats, p.Patterns...)
			}
			if len(pats) == 0 {
				logf("app roles: %s card role %q guards no path", a.Name, r)
				continue
			}
			logf("app roles: %s card role %q guards %s; any ordinary role of the app reaches these paths as well", a.Name, r, strings.Join(pats, " "))
		}
	}
}

// forgetRoles drops the cached role data, so the next decision reads it again.
func (s *Server) forgetRoles() {
	s.roleCache.mu.Lock()
	s.roleCache.ok = false
	s.roleCache.mu.Unlock()
}

// roleData returns the role assignments, domain rules and cards, from memory
// when the copy is recent. A failed read keeps the last good copy; with none,
// it returns an empty state, which admits nobody through a role.
func (s *Server) roleData(ctx context.Context) roleState {
	return s.roleDataAt(ctx, s.now())
}

// roleDataAt is roleData, judging and stamping the copy at now.
func (s *Server) roleDataAt(ctx context.Context, now time.Time) roleState {
	s.roleCache.mu.Lock()
	defer s.roleCache.mu.Unlock()
	if s.roleCache.ok && now.Sub(s.roleCache.at) < roleCacheTTL && !now.Before(s.roleCache.at) {
		return s.roleCache.state
	}
	as, err := s.store.ListRoleAssignments(ctx, "")
	if err != nil {
		slog.Error("app roles: reading assignments", "err", logErr(err))
		return s.roleCache.state
	}
	domains, err := s.store.ListGroupDomains(ctx)
	if err != nil {
		slog.Error("app roles: reading domain rules", "err", logErr(err))
		return s.roleCache.state
	}
	codes, err := s.store.ListBreakGlassCodes(ctx)
	if err != nil {
		slog.Error("app roles: reading cards", "err", logErr(err))
		return s.roleCache.state
	}
	cards := make(map[int64]store.BreakGlassCode, len(codes))
	for _, c := range codes {
		cards[c.ID] = store.BreakGlassCode{ID: c.ID, App: c.App, Role: c.Role, Status: c.Status}
	}
	invites, err := s.store.ListInvitations(ctx)
	if err != nil {
		slog.Error("app roles: reading invitations", "err", logErr(err))
		return s.roleCache.state
	}
	groups, err := s.store.ListGroups(ctx)
	if err != nil {
		slog.Error("app roles: reading groups", "err", logErr(err))
		return s.roleCache.state
	}
	invited, invitedRoles := map[string]bool{}, map[string]bool{}
	for _, v := range invites {
		// An invitation to a card role gives nothing, so it lets nobody in.
		if v.Open(now) && !s.appRoles.CardRole(v.App, v.Role) {
			invited[v.Email] = true
			invitedRoles[roleKey(v.App, v.Role)] = true
		}
	}
	st := roleState{assignments: as, domains: domains, cards: cards, invited: invited, invitedRoles: invitedRoles}
	st.staff, st.staffOrder, st.domainRank = staffFromGroups(groups, domains, as, s.appRoles.Ordinary)
	st.staffOnly = staffOnlyByRoles(as)
	st.addressForms = addressFormsByDomain(groups, domains, domainGroupsHolding(as, s.appRoles.Ordinary))
	s.roleCache.state = st
	s.roleCache.at = now
	s.roleCache.ok = true
	s.roleCache.have = true
	if s.roleCache.stale {
		s.roleCache.stale = false
		slog.Info("app roles: the database can be read again; the gateway decides from it as before")
	}
	return s.roleCache.state
}

// roleDataFresh is roleData, with ok true only when the copy was read from
// the store within roleCacheTTL of the same moment the refresh was judged
// at: false while a read keeps failing and the cache is older, so a caller
// that must fail closed can refuse.
func (s *Server) roleDataFresh(ctx context.Context) (roleState, bool) {
	now := s.now()
	st := s.roleDataAt(ctx, now)
	s.roleCache.mu.Lock()
	defer s.roleCache.mu.Unlock()
	return st, s.roleCache.ok && s.roleCache.have && now.Sub(s.roleCache.at) < roleCacheTTL && !now.Before(s.roleCache.at)
}

// copyUnreliable reports whether the copy of the role data in memory cannot
// be decided from: it has never been read, or it was last read outageCeiling
// or more ago. It does not read the store; rolesUnavailable reads first. The
// first time a copy is found past the ceiling it is logged, and a successful
// read (roleData) logs the recovery.
func (s *Server) copyUnreliable() bool {
	now := s.now()
	s.roleCache.mu.Lock()
	defer s.roleCache.mu.Unlock()
	if !s.roleCache.have {
		return true
	}
	if now.Sub(s.roleCache.at) < outageCeiling {
		return false
	}
	if !s.roleCache.stale {
		s.roleCache.stale = true
		slog.Warn("app roles: the database has not been read since the time given: /verify, renewal, sign-in, the members endpoint and feed syncs are refused until it can be read", "since", s.roleCache.at.UTC().Format(time.RFC3339))
	}
	return true
}

// roleDataLoaded is roleData, with ok false while the role data has never
// been read: the store failed at every attempt so far.
func (s *Server) roleDataLoaded(ctx context.Context) (roleState, bool) {
	st := s.roleData(ctx)
	s.roleCache.mu.Lock()
	defer s.roleCache.mu.Unlock()
	return st, s.roleCache.have
}

// staffFromGroups works out the staff domains: those of the domain groups
// that hold at least one app role the manifest declares (declared reports
// whether it does, and that it is not a card role, which a domain group
// cannot hold), ordered by their groups' creation, oldest first. An
// assignment left behind for an app or role the manifest no longer declares,
// or for a role that has since become a card role, makes nobody staff. A domain-group assignment has no end date (the store
// refuses one), so holding a role is simply having an assignment. rank
// orders every domain group's domains the same way, whether or not the group
// holds a role.
func staffFromGroups(groups []store.Group, domains map[string][]string, as []store.RoleAssignment, declared func(app, role string) bool) (staff map[string]bool, order []string, rank map[string]int) {
	dg := domainGroupsOldestFirst(groups)
	held := domainGroupsHolding(as, declared)
	staff, rank = map[string]bool{}, map[string]int{}
	for _, g := range dg {
		for _, d := range domains[g.Name] {
			if _, seen := rank[d]; !seen {
				rank[d] = len(rank)
			}
			if held[g.Name] && !staff[d] {
				staff[d] = true
				order = append(order, d)
			}
		}
	}
	return staff, order, rank
}

// domainGroupsHolding are the domain groups that hold at least one app role
// the manifest declares (declared reports whether it does, and that it is
// not a card role).
func domainGroupsHolding(as []store.RoleAssignment, declared func(app, role string) bool) map[string]bool {
	held := map[string]bool{}
	for _, a := range as {
		if a.Kind == store.AssignDomainGroup && declared(a.App, a.Role) {
			held[a.Ref] = true
		}
	}
	return held
}

// domainGroupsOldestFirst returns the domain groups in the order of their
// creation, oldest first, and by name within the same second.
func domainGroupsOldestFirst(groups []store.Group) []store.Group {
	var dg []store.Group
	for _, g := range groups {
		if g.Kind == store.GroupKindDomain {
			dg = append(dg, g)
		}
	}
	sort.SliceStable(dg, func(i, j int) bool {
		if !dg[i].CreatedAt.Equal(dg[j].CreatedAt) {
			return dg[i].CreatedAt.Before(dg[j].CreatedAt)
		}
		return dg[i].Name < dg[j].Name
	})
	return dg
}

// roleEnv is the decision environment for the current role data.
func (s *Server) roleEnv(st roleState) roles.Env {
	return roles.Env{Networks: s.cfg.NetworkRanges, Domains: st.domains, Now: s.now()}
}

// wantsRoles reports whether the guard named an app (or a role).
func wantsRoles(r *http.Request) bool {
	return r.Header.Get(headerApp) != "" || r.Header.Get(headerRole) != ""
}

// roleRequest reads and checks the app and role a guard asks for. It logs and
// returns ok=false for a guard that names an app or role the manifest does not declare, or that guards a host the
// manifest does not give the app (see roleRequestProblem).
func (s *Server) roleRequest(w http.ResponseWriter, r *http.Request) (app, role string, ok bool) {
	app, role, problem := s.roleRequestProblem(r)
	if problem != "" {
		// Bounded, since every request through a guard can reach it: a
		// flood of dot segments must not fill the disk. The path itself is
		// never logged; it may carry an app's token.
		kind, reason := refusedGuard, reasonGuard
		if problem == problemDotSegment {
			kind, reason = refusedDots, reasonDotSegment
		}
		noteReason(w, reason)
		s.logRefusal(kind, r, "a guard the app roles manifest does not allow", "app", app, "role", role, "host", r.Header.Get("X-Forwarded-Host"), "problem", problem)
		return "", "", false
	}
	return app, role, true
}

// cardForGuard reports whether a break-glass session's card names the app the
// guard asks about. An unknown or unreadable card names no app.
func (s *Server) cardForGuard(r *http.Request, id *session.Identity) bool {
	app, _, problem := s.roleRequestProblem(r)
	if problem != "" {
		return false
	}
	c, ok := s.roleData(r.Context()).cards[id.Card]
	return ok && c.App == app
}

// roleRequestProblem is roleRequest's check without the log: the app and
// role asked for, and why the request is refused, or "" when it is not. A
// guard's host must be one of the app's hosts in the manifest, so a guard
// copied onto another site cannot borrow an app's roles.
func (s *Server) roleRequestProblem(r *http.Request) (app, role, problem string) {
	app = strings.TrimSpace(r.Header.Get(headerApp))
	role = strings.TrimSpace(r.Header.Get(headerRole))
	if role == "" {
		role = roles.UserRole
	}
	switch {
	case r.Header.Get("X-Auth-Policy") != "":
		// Only an older guard sends a policy, and an older guard does not
		// delete a client's X-Auth-App or X-Auth-Role, so the app and role on
		// such a request may be the client's own. No server's auth.caddy
		// defines an older guard any longer; the refusal stays so that one
		// copied back by mistake fails closed.
		return app, role, "the guard sends X-Auth-Policy, which only an older guard sends"
	case !s.appRoles.Has(app, role):
		return app, role, "not in the app roles manifest"
	case !s.appRoles.Apps[app].ServesHost(forwardedHost(r)):
		return app, role, "the host is not one of the app's hosts in the app roles manifest"
	case hasDotSegment(r.Header.Get("X-Forwarded-Uri")):
		return app, role, problemDotSegment
	}
	return app, role, ""
}

// problemDotSegment is roleRequestProblem's refusal of a path with a dot
// segment.
const problemDotSegment = "the path has a dot segment"

// forwardedHost is the host the guard runs on, as Caddy sets it, lower-case
// and without a port.
func forwardedHost(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(h)
}

// clientAddr is the client address the gateway trusts, as a netip.Addr.
func clientAddr(r *http.Request) netip.Addr {
	a, err := netip.ParseAddr(clientIP(r))
	if err != nil {
		return netip.Addr{}
	}
	return a
}

// heldRoles returns the roles a session holds in app. Lists come from the
// session's groups, which are kept current by renewal (see groupsStale).
func (s *Server) heldRoles(r *http.Request, id *session.Identity, app string) []string {
	st := s.roleData(r.Context())
	sub := roles.Subject{
		Session:    true,
		Email:      id.Email,
		Guest:      id.Kind == session.KindGuest,
		BreakGlass: id.Kind == session.KindBreakGlass,
		Lists:      sessionLists(id),
		Addr:       clientAddr(r),
	}
	if requiresPerson(r) {
		// A person guard admits a person by what they hold themselves: a
		// role given to the network they are inside is left out, so a guest,
		// or staff without the role, cannot borrow it from the network.
		sub.Addr = netip.Addr{}
	}
	if sub.BreakGlass {
		if c, ok := st.cards[id.Card]; ok && c.Status == store.BreakGlassActive {
			sub.CardApp, sub.CardRole = c.App, c.Role
		}
	}
	return s.declaredOnly(app, roles.Held(s.appRoles.Apps[app], sub, st.assignments, s.roleEnv(st)))
}

// declaredOnly is held without the roles the manifest no longer declares for
// app. An assignment left behind for a retired role is kept in the store, and
// still makes a list staff only (staffOnlyByRoles), but it neither admits a
// request nor is sent to the app in Remote-Roles, so an app never acts on a
// role the operator has retired.
func (s *Server) declaredOnly(app string, held []string) []string {
	out := held[:0:0]
	for _, r := range held {
		if s.appRoles.Has(app, r) {
			out = append(out, r)
		}
	}
	return out
}

// sessionLists are the lists a session's person belongs to: its groups
// without the tier token (user, admin or guest) and any other reserved name,
// which BuildGroups never takes from a stored group, so a list assignment
// matches real membership only.
func sessionLists(id *session.Identity) map[string]bool {
	out := map[string]bool{}
	for _, g := range strings.Split(id.Groups, ",") {
		if g = strings.TrimSpace(g); g != "" && !authz.IsReservedGroup(g) {
			out[g] = true
		}
	}
	return out
}

// verifyByRole decides a signed-in request whose guard names an app. A
// refusal re-reads the person's groups once, in case an administrator has
// just added them to a list.
func (s *Server) verifyByRole(w http.ResponseWriter, r *http.Request, id *session.Identity, now time.Time, renewed bool) {
	app, role, ok := s.roleRequest(w, r)
	if !ok {
		s.redirectToDenied(w, r)
		return
	}
	if id.Kind == session.KindGuest || id.Kind == session.KindMember {
		// A guest or a member is an outsider, so a list that has become
		// staff only since the session's groups were worked out is dropped
		// now.
		id.Groups = s.guestGroupsNow(r.Context(), id)
	}
	held := s.heldRoles(r, id, app)
	if !roles.Admits(s.appRoles.Apps[app], held, role) {
		if renewed || (!personSession(id) && id.Kind != session.KindGuest) || s.groupRecheck.fresh(id.Email, id.Groups, now) {
			s.refuseRole(w, r, id, app, role)
			return
		}
		gen := s.groupRecheck.generation()
		current, ok := s.currentGroups(r, id)
		if !ok {
			s.refuseRole(w, r, id, app, role)
			return
		}
		if current == id.Groups {
			s.groupRecheck.confirm(id.Email, id.Groups, now, gen)
			s.refuseRole(w, r, id, app, role)
			return
		}
		var groups *string
		if current != "" {
			groups = &current
		}
		if !s.renewSessionWith(w, r, id, now, groups) {
			return
		}
		if held = s.heldRoles(r, id, app); !roles.Admits(s.appRoles.Apps[app], held, role) {
			s.refuseRole(w, r, id, app, role)
			return
		}
	}
	s.access.record(r.Context(), id.Email, r.Header.Get("X-Forwarded-Host"), id.Kind, now)
	// A person's admission keeps their roles in the app from being removed
	// as unused (access_review.go). Any admission counts, not only one their
	// own grant made: the review then errs towards keeping a role. A guest
	// counts only while holding a grant in the app given to their address.
	switch {
	case personSession(id):
		s.roleUse.record(r.Context(), id.Email, app, now, nil)
	case id.Kind == session.KindGuest:
		s.roleUse.record(r.Context(), id.Email, app, now, func() bool { return s.holdsPersonGrant(r.Context(), id.Email, app, now) })
	}
	reader := "person"
	if id.Kind == session.KindBreakGlass {
		reader = "card"
	}
	s.admit(w, app, id.Email, strings.Join(held, ","), reader, now)
}

// refuseRole sends a signed-in reader whose roles do not admit them to the
// denial page, and logs the refusal (ASVS V16.3.2).
func (s *Server) refuseRole(w http.ResponseWriter, r *http.Request, id *session.Identity, app, role string) {
	noteReason(w, reasonNoRole)
	s.logRefusal(refusedRole, r, "the reader holds no role in the app that admits them", "reader", readerKind(id), "email", id.Email, "app", app, "role", role, "host", r.Header.Get("X-Forwarded-Host"))
	s.redirectToDenied(w, r)
}

// readerKind names a session's kind for the log.
func readerKind(id *session.Identity) string {
	if id.Kind == "" {
		return "person"
	}
	return id.Kind
}

// blankIdentity sends each named identity header with an empty value. A guard
// that copies a header the gateway does not send hands the app Caddy's
// placeholder text, "{http.reverse_proxy.header.…}", rather than nothing; an
// empty header makes the copy empty too. Apps decide by Remote-Roles, and the
// gateway sends no groups: no guard copies Remote-Groups, and every guard
// strips any a client sends.
func blankIdentity(w http.ResponseWriter, names ...string) {
	for _, n := range names {
		w.Header()[n] = []string{""}
	}
}

// verifyByNetwork admits a request with no session when its guard names an
// app role that is given to a network the client is inside. It reports
// whether it wrote a response; when it did not, the caller sends the request
// to sign in as before.
//
// A guard naming an app or role the manifest does not declare, or guarding a host that is not the
// app's, admits nobody through a network and is sent to sign in like any
// other (see roleLoginHint), so a visitor with no session cannot tell
// declared names from undeclared ones; once signed in, it is refused.
func (s *Server) verifyByNetwork(w http.ResponseWriter, r *http.Request) bool {
	app, role, ok := s.roleRequest(w, r)
	if !ok {
		return false
	}
	st := s.roleData(r.Context())
	held := s.declaredOnly(app, roles.Held(s.appRoles.Apps[app], roles.Subject{Addr: clientAddr(r)}, st.assignments, s.roleEnv(st)))
	if !roles.Admits(s.appRoles.Apps[app], held, role) {
		return false
	}
	// No identity: the app sees an empty Remote-User and the roles the
	// network holds.
	s.admit(w, app, "", strings.Join(held, ","), "network", s.now())
	return true
}

// logPrintf is proclog.Printf, for the start checks that take a
// printf-style logger: each sentence is one record, its level taken from
// its first word.
func logPrintf(format string, args ...any) { proclog.Printf(format, args...) }
