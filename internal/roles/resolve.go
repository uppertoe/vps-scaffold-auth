package roles

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// UserRole is the role every app has. Holding any ordinary role in an app
// admits a request for its user role (see Admits). A card holds either the
// user role or one of its app's card roles.
const UserRole = store.RoleUser

// Subject is who is asking, as /verify sees the request.
type Subject struct {
	// Session is false for a request with no session at all; such a request
	// can hold a role only through a network.
	Session bool
	Email   string
	// Guest and BreakGlass mark those session kinds. Neither is ever matched
	// by a domain rule.
	Guest      bool
	BreakGlass bool
	// CardApp and CardRole are the app role the scanned card names; both are
	// empty for a card made for a group before app roles, which holds nothing.
	CardApp, CardRole string
	// Lists are the list groups the person belongs to.
	Lists map[string]bool
	// Addr is the client address the gateway trusts (see clientIP), used
	// only for network assignments.
	Addr netip.Addr
}

// Env is the gateway state a decision reads.
type Env struct {
	Networks map[string][]netip.Prefix // NETWORK_RANGES
	Domains  map[string][]string       // domain group -> its domains
	Now      time.Time
}

// Honoured reports whether an assignment can give its role. A network or
// guests identify nobody, so, like a card, they hold only the user role; an
// older assignment of a network or guests to any other role (the store has
// refused one since) is ignored.
func Honoured(a store.RoleAssignment) bool {
	return (a.Kind != store.AssignNetwork && a.Kind != store.AssignGuests) || a.Role == UserRole
}

// Held returns the roles subject holds in app a, sorted, from that app's
// assignments (assignments for other apps are ignored). A nil app holds
// nothing.
//
// The rules:
//   - a network assignment admits anyone inside the network, signed in or not
//     but never a break-glass session, to the user role only, as a guests
//     assignment does;
//   - a request with no session holds nothing else;
//   - a break-glass session holds only the role its card names in the app its
//     card names, and only when that role is the user role or one of the
//     app's card roles; it holds nothing through networks, groups, people,
//     guests or domains;
//   - an assignment of a card role gives nothing, since only a card can hold
//     one;
//   - a domain rule never matches a guest or a break-glass session;
//   - a guests assignment admits any signed-in person who is not break-glass;
//   - a person assignment counts until its end, and a list by membership;
//   - in a @tenant app nothing here gives a role: its roles are held only
//     within a workspace (Workspaces.WorkspaceHeld).
func Held(ap *App, s Subject, as []store.RoleAssignment, env Env) []string {
	if ap == nil || ap.Tenant {
		return []string{}
	}
	app := ap.Name
	held := map[string]bool{}
	email := strings.ToLower(strings.TrimSpace(s.Email))
	domain := ""
	if i := strings.LastIndexByte(email, '@'); i >= 0 {
		domain = email[i+1:]
	}
	if s.Session && s.BreakGlass && s.CardApp == app && (s.CardRole == UserRole || ap.CardRole(s.CardRole)) {
		held[s.CardRole] = true
	}
	for _, a := range as {
		if a.App != app || held[a.Role] || !Honoured(a) || ap.CardRole(a.Role) {
			continue
		}
		switch a.Kind {
		case store.AssignNetwork:
			// A break-glass session holds exactly its card's one role in its
			// own app, so a card scanned inside a network gains nothing there
			// from the network. In any other app the card's session is no
			// different from an anonymous visitor at the same address, and
			// the network admits it as it would admit them.
			if !(s.BreakGlass && s.CardApp == app) && inNetwork(s.Addr, env.Networks[a.Ref]) {
				held[a.Role] = true
			}
		case store.AssignGuests:
			if s.Session && !s.BreakGlass {
				held[a.Role] = true
			}
		case store.AssignDomainGroup:
			if s.Session && !s.BreakGlass && !s.Guest && domain != "" && contains(env.Domains[a.Ref], domain) {
				held[a.Role] = true
			}
		case store.AssignList:
			if s.Session && !s.BreakGlass && s.Lists[a.Ref] {
				held[a.Role] = true
			}
		case store.AssignPerson:
			if s.Session && !s.BreakGlass && email != "" && a.Ref == email && current(a, env.Now) {
				held[a.Role] = true
			}
		}
	}
	out := make([]string, 0, len(held))
	for r := range held {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// Admits reports whether the roles held in app a satisfy a path guarded by
// role. This is the admission ladder:
//   - holding role itself always admits;
//   - a path guarded by the user role or by a card role also admits anyone
//     who holds an ordinary role, that is any role of the app that is not a
//     card role (the user role included);
//   - a card role never stands in for any other role, so a card that holds a
//     card role reaches only the paths guarded by that role;
//   - any other role admits only its own holders.
//
// A nil app admits nobody.
func Admits(a *App, held []string, role string) bool {
	if a == nil {
		return false
	}
	widen := role == UserRole || a.CardRole(role)
	for _, h := range held {
		if h == role || (widen && !a.CardRole(h)) {
			return true
		}
	}
	return false
}

// MaySignIn reports whether email holds a role in some app through a domain
// group, a list or a current person assignment. Networks and guests do not
// count: they admit people, but they are not a reason to let an address sign
// in. Nor does an assignment of one of m's card roles, which gives nothing.
// lists are the list groups the address belongs to.
func MaySignIn(m Manifest, email string, lists map[string]bool, as []store.RoleAssignment, env Env) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	i := strings.LastIndexByte(email, '@')
	if i < 0 {
		return false
	}
	domain := email[i+1:]
	for _, a := range as {
		if m.CardRole(a.App, a.Role) || m.Tenant(a.App) {
			continue
		}
		switch a.Kind {
		case store.AssignDomainGroup:
			if contains(env.Domains[a.Ref], domain) {
				return true
			}
		case store.AssignList:
			if lists[a.Ref] {
				return true
			}
		case store.AssignPerson:
			if a.Ref == email && current(a, env.Now) {
				return true
			}
		}
	}
	return false
}

// SignInDomains is what the sign-in page may say about a role guard before
// anyone has typed an address. domains are the email domains of the domain
// groups that hold role in app a (for the user role or a card role, any
// ordinary role in the app, since any ordinary role admits it; an assignment
// of a card role gives nothing), sorted and without repeats. onlyDomains reports
// whether those groups are the only assignments that could admit anyone, so
// an address at none of the domains could never be admitted: it is false
// when a list, a current person assignment, a network or guests also hold
// the role, and when there are no domains at all. Cards and invitations are
// not assignments; the caller weighs them.
func SignInDomains(ap *App, role string, as []store.RoleAssignment, env Env) (domains []string, onlyDomains bool) {
	if ap == nil || ap.Tenant {
		return nil, false
	}
	onlyDomains = true
	seen := map[string]bool{}
	widen := role == UserRole || ap.CardRole(role)
	for _, a := range as {
		if a.App != ap.Name || (a.Role != role && !widen) || !Honoured(a) || ap.CardRole(a.Role) {
			continue
		}
		switch a.Kind {
		case store.AssignDomainGroup:
			for _, d := range env.Domains[a.Ref] {
				if !seen[d] {
					seen[d] = true
					domains = append(domains, d)
				}
			}
		case store.AssignPerson:
			// An ended person assignment admits nobody, so it does not
			// stand in the way of declining.
			if current(a, env.Now) {
				onlyDomains = false
			}
		default:
			onlyDomains = false
		}
	}
	sort.Strings(domains)
	return domains, onlyDomains && len(domains) > 0
}

// Workspaces are the workspace grants a decision reads, as the store holds
// them: the workspaces, who is a member of each, and the roles each member
// holds there.
type Workspaces struct {
	Spaces  []store.Workspace
	Members []store.WorkspaceMember
	Roles   []store.WorkspaceRole
}

// MemberOf returns the workspaces of app a that email is a current member
// of, sorted: the workspace exists and is not retired, and the membership
// has not reached its end. A nil app, or one that is not a @tenant app, has
// none.
func (w Workspaces) MemberOf(a *App, email string, now time.Time) []string {
	if a == nil || !a.Tenant {
		return nil
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return nil
	}
	live := map[string]bool{}
	for _, s := range w.Spaces {
		if s.App == a.Name && s.RetiredAt.IsZero() {
			live[s.ID] = true
		}
	}
	var out []string
	for _, m := range w.Members {
		if m.App == a.Name && m.Email == email && live[m.Workspace] && (m.Until.IsZero() || now.Before(m.Until)) {
			out = append(out, m.Workspace)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// WorkspaceHeld returns the roles email holds in workspace ws of app a,
// sorted: only while email is a current member of ws (MemberOf), only from
// the grants made in ws itself, and only roles a declares that are not card
// roles. A grant in any other workspace, of this app or another, gives
// nothing here.
func (w Workspaces) WorkspaceHeld(a *App, email, ws string, now time.Time) []string {
	if ws == "" || !slices.Contains(w.MemberOf(a, email, now), ws) {
		return []string{}
	}
	email = strings.ToLower(strings.TrimSpace(email))
	held := map[string]bool{}
	for _, r := range w.Roles {
		if r.App != a.Name || r.Workspace != ws || r.Email != email || a.CardRole(r.Role) {
			continue
		}
		if _, declared := a.Roles[r.Role]; declared {
			held[r.Role] = true
		}
	}
	out := make([]string, 0, len(held))
	for r := range held {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// MaySignIn reports whether email is a current member of a workspace of
// some @tenant app in m and holds a role there, so that a workspace's
// member may sign in as anyone else given a role may.
func (w Workspaces) MaySignIn(m Manifest, email string, now time.Time) bool {
	for _, a := range m.Apps {
		for _, ws := range w.MemberOf(a, email, now) {
			if len(w.WorkspaceHeld(a, email, ws, now)) > 0 {
				return true
			}
		}
	}
	return false
}

func current(a store.RoleAssignment, now time.Time) bool {
	return a.Until.IsZero() || now.Before(a.Until)
}

func inNetwork(addr netip.Addr, prefixes []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
