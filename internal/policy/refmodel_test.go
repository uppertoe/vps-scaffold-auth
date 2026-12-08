package policy_test

// The reference model of the admission step, written for R01 (differential
// testing of policy.Decide against an independent model).
//
// Independence: this file was written from the documented semantics alone,
// before the body of policy.Decide was read. It uses the exported TYPES of
// internal/policy only in refmodel_adapter_test.go, never here. The sources
// are listed in refmodel_sources_test.go and in the pull request.
//
// The model is deliberately plain: one rule after another, no caching, no
// speed. Where the documents are silent the model takes the simplest reading
// and says so in a comment marked AMBIGUOUS; each such reading is a
// prediction the differential test then checks.

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/uppertoe/vps-scaffold-auth/internal/testkit/refgen"
)

// ---- the world the model speaks about ----------------------------------
//
// The types and the generator live in internal/testkit/refgen, shared with
// the server tests; the model keeps its old names for them.

type (
	mApp    = refgen.App
	mGrant  = refgen.Grant
	mReader = refgen.Reader
	mGuard  = refgen.Guard
	Case    = refgen.Case
)

const (
	gkPerson  = refgen.GkPerson
	gkList    = refgen.GkList
	gkDomain  = refgen.GkDomain
	gkNetwork = refgen.GkNetwork
	gkGuests  = refgen.GkGuests

	rkNone    = refgen.RkNone
	rkStaff   = refgen.RkStaff
	rkMember  = refgen.RkMember
	rkGuest   = refgen.RkGuest
	rkCard    = refgen.RkCard
	rkUnknown = refgen.RkUnknown
	rkSmoke   = refgen.RkSmoke
)

// ---- the model's answer -------------------------------------------------

type mDecision struct {
	Outcome    string // allow, sign_in, denied, denied_person_only, unavailable
	Reason     string
	Reader     string // person, network, card, or "" for a refusal
	User       string
	Roles      []string
	MayRecheck bool
	Refusals   []string // kinds in order: no_app, person_only, guard, dot_segment, role
	App, Role  string
	// Groups are the session's groups as decided from: an outsider's (a guest's
	// or a member's) without the lists that are staff only, the tier words
	// kept, once the guard has passed the manifest.
	Groups string

	// Explanation, used by the coverage measure and the property checks.
	Rule    string
	Witness []mGrant
}

// opts switch one rule off. They exist only so the coverage measure can
// say which cases a rule decides (a case is "decided by expiry" when
// ignoring expiry changes the answer); the default model has them all on.
type opts struct {
	ignoreExpiry    bool
	ignoreStaffOnly bool
	outsiderDomain  bool // let a guest be matched by a domain
	memberDomainCap bool // cap a member to User through a domain (the first, mistaken reading)
	subdomain       bool // let a subdomain match its parent domain
	reservedLists   bool // let a tier marker word count as a list
	networkAtPerson bool // let the network speak at a person guard
}

// StaffOnlyLists: "A list that holds any app role other than User, for an
// app or role the manifest declares or not, and a card role included, is
// staff only" (G34).
func StaffOnlyLists(gs []mGrant) map[string]bool { return refgen.StaffOnlyLists(gs) }

func inNetwork(c Case, name string, addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	// AMBIGUOUS: an IPv4-mapped IPv6 address is the same client as the
	// plain IPv4 address; the model reads it so.
	addr = addr.Unmap()
	for _, p := range c.Networks[name] {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func domainOf(email string) string {
	i := strings.LastIndexByte(email, '@')
	if i < 0 {
		return ""
	}
	return strings.ToLower(email[i+1:])
}

// heldBySession returns the roles a signed-in person holds in app a, sorted,
// and the grants that gave them.
func heldBySession(c Case, a *mApp, o opts) ([]string, []mGrant) {
	r := c.Reader
	email := strings.ToLower(r.Email)
	staffOnly := StaffOnlyLists(c.Grants)
	outsider := r.Kind == rkGuest || r.Kind == rkMember
	held := map[string]bool{}
	var wit []mGrant
	give := func(g mGrant) {
		held[g.Role] = true
		wit = append(wit, g)
	}
	for _, g := range c.Grants {
		if g.App != a.Name || !a.Declares(g.Role) || a.IsCardRole(g.Role) {
			continue // another app, a retired role, or a card role: nothing
		}
		switch g.Kind {
		case gkPerson:
			if g.Ref == email && (g.Current(c.Now) || o.ignoreExpiry) {
				give(g) // whatever the session's kind (owner's decision 2026-12-07)
			}
		case gkList:
			// A group stored under a tier name (admin, user, guest) is
			// refused by the store; if legacy data holds one it is never
			// a list a person is on (authz.IsReservedGroup's doc).
			lists := r.Lists
			if o.reservedLists {
				lists = append(slices.Clone(lists), r.Markers...)
			}
			if (reservedName(g.Ref) && !o.reservedLists) || !slices.Contains(lists, g.Ref) {
				continue
			}
			if outsider && staffOnly[g.Ref] && !o.ignoreStaffOnly {
				continue
			}
			give(g)
		case gkDomain:
			if r.Kind == rkGuest && !o.outsiderDomain {
				continue // a domain rule never matches a guest
			}
			ok := false
			for _, d := range c.Domains[g.Ref] {
				if strings.ToLower(d) == domainOf(email) || o.subdomain && strings.HasSuffix(domainOf(email), "."+strings.ToLower(d)) {
					ok = true
				}
			}
			if !ok {
				continue
			}
			// A guest never matches a domain (above). A member whose
			// address is at a role-holding domain is staff under G33, so
			// the session keeps the domain's roles until renewal re-tiers
			// it; an independent review on PR 226 found this to be a documentation error (finding F2).
			if o.memberDomainCap && r.Kind == rkMember && g.Role != "user" {
				continue
			}
			give(g)
		case gkNetwork:
			if g.Role != "user" {
				continue // a network can be given only the User role
			}
			if c.Guard.Person && !o.networkAtPerson {
				continue
			}
			if inNetwork(c, g.Ref, r.Addr) {
				give(g)
			}
		case gkGuests:
			if g.Role != "user" {
				continue
			}
			give(g)
		}
	}
	return sortedKeys(held), wit
}

// networkRoles: what a request holds by the network alone (no session, or
// a card that is answered as an anonymous visitor).
func networkRoles(c Case, a *mApp) ([]string, []mGrant) {
	var wit []mGrant
	for _, g := range c.Grants {
		if g.App == a.Name && g.Kind == gkNetwork && g.Role == "user" && a.Declares("user") && inNetwork(c, g.Ref, c.Reader.Addr) {
			wit = append(wit, g)
		}
	}
	if len(wit) == 0 {
		return nil, nil
	}
	return []string{"user"}, wit
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// admits is the admission ladder (G48): holding the role admits; a path for
// the user role or a card role also admits any ordinary role; nothing else.
func admits(a *mApp, held []string, role string) bool {
	if slices.Contains(held, role) {
		return true
	}
	if role == "user" || a.IsCardRole(role) {
		for _, h := range held {
			if !a.IsCardRole(h) {
				return true
			}
		}
	}
	return false
}

// guardProblem: why the manifest does not allow the guard, as "guard",
// "dot_segment", or "" when it allows it.
// AMBIGUOUS: when a guard has both a manifest problem and a dot segment the
// documents do not say which is named; the model names the manifest problem.
func guardProblem(c Case) string {
	g := c.Guard
	role := g.Role
	if role == "" {
		role = "user"
	}
	a := c.AppNamed(g.App)
	if g.OlderGuard || a == nil || !a.Declares(role) || !a.Serves(g.Host) {
		return "guard"
	}
	if g.DotSegment {
		return "dot_segment"
	}
	return ""
}

// Ref decides the case, as the documents describe the admission step.
func Ref(c Case) mDecision { return RefWith(c, opts{}) }

func RefWith(c Case, o opts) mDecision {
	d := refDecide(c, o)
	r := c.Reader
	groups := slices.Concat(r.Markers, r.Lists)
	// A guest's or member's staff-only lists are left out once the guard has
	// passed the manifest, which only a person's own sign-in gets to.
	if (r.Kind == rkGuest || r.Kind == rkMember) && (d.Rule == "allow/person" || d.Rule == "deny/session") {
		staffOnly := StaffOnlyLists(c.Grants)
		groups = slices.DeleteFunc(slices.Clone(groups), func(x string) bool { return !reservedName(x) && staffOnly[x] })
	}
	d.Groups = strings.Join(groups, ",")
	return d
}

func refDecide(c Case, o opts) mDecision {
	g, r := c.Guard, c.Reader
	role := g.Role
	if role == "" {
		role = "user"
	}
	d := mDecision{App: g.App, Role: role}
	deny := func(outcome, reason, rule string, refusals ...string) mDecision {
		d.Outcome, d.Reason, d.Rule, d.Refusals = outcome, reason, rule, refusals
		return d
	}

	// 1. A session of a kind the handler does not map, and the deploy
	// check's smoke session, are refused at every guard, whatever the role
	// data (G89, and the exhaustive test's invariants).
	if r.Kind == rkUnknown {
		return deny("denied", "unknown_kind", "unknown_kind")
	}
	if r.Kind == rkSmoke {
		return deny("denied", "smoke", "smoke")
	}
	// 3a. A request with no session at a guard that names no app, or at a
	// person guard, is sent to sign in before the role data is consulted
	// (Decide's own doc, step 1; finding A1 was the model's mistake).
	if r.Kind == rkNone && (!g.Named || g.Person) {
		return deny("sign_in", "sign_in", "signin/anonymous_early")
	}
	// 2. Role data that cannot be relied on never admits.
	if c.Unavailable {
		return deny("unavailable", "unavailable", "unavailable")
	}
	// 3. A guard that names no app. A session is refused; a request with no
	// session is sent to sign in (reference table).
	if !g.Named {
		if r.Kind == rkNone {
			return deny("sign_in", "sign_in", "no_app/anonymous")
		}
		return deny("denied", "no_app", "no_app/session", "no_app")
	}
	// 4. A card at a person guard.
	if r.Kind == rkCard && g.Person {
		return deny("denied_person_only", "person_only", "person_only", "person_only")
	}
	problem := guardProblem(c)
	a := c.AppNamed(g.App)

	// 5. A card outside its own app, withdrawn, or unknown to the role data
	// is answered as an anonymous visitor at its address would be, except
	// that it is signed in, so a refusal is a denial rather than a sign-in.
	cardAsAnonymous := r.Kind == rkCard && !(r.HasCard && r.CardActive && r.CardApp == g.App)
	if r.Kind == rkCard && !cardAsAnonymous {
		// The card in its own app.
		if problem != "" {
			// AMBIGUOUS: the documents give the double log only for a card in
			// another app; the model first read a card in its own app as
			// logged once, and Decide logs it twice (F1 in the PR); this line
			// now follows Decide.
			return deny("denied", problem, "guard/card", refusalFor(problem), refusalFor(problem))
		}
		var held []string
		if a.Declares(r.CardRole) && (r.CardRole == "user" || a.IsCardRole(r.CardRole)) {
			held = []string{r.CardRole}
		}
		if admits(a, held, role) {
			d.Outcome, d.Reason, d.Reader, d.User, d.Roles, d.Rule = "allow", "role", "card", r.Email, held, "allow/card"
			return d
		}
		return deny("denied", "no_role", "deny/card", "role")
	}
	if r.Kind == rkNone || cardAsAnonymous {
		pre := "anonymous"
		if cardAsAnonymous {
			pre = "card_elsewhere"
		}
		if problem != "" {
			if r.Kind == rkNone {
				return deny("sign_in", problem, "guard/anonymous", refusalFor(problem))
			}
			// A card in another app at a guard that is not allowed is logged
			// twice (TestDecideRefusalsInOrder).
			return deny("denied", problem, "guard/card_elsewhere", refusalFor(problem), refusalFor(problem))
		}
		held, wit := networkRoles(c, a)
		if g.Person {
			held = nil
		}
		if admits(a, held, role) {
			d.Outcome, d.Reason, d.Reader, d.Roles, d.Rule, d.Witness = "allow", "network", "network", held, "allow/network/"+pre, wit
			return d
		}
		if r.Kind == rkNone {
			return deny("sign_in", "sign_in", "signin/anonymous")
		}
		return deny("denied", "no_role", "deny/card_elsewhere", "role")
	}
	// A person's own sign-in: staff, member, guest.
	if problem != "" {
		return deny("denied", problem, "guard/session", refusalFor(problem))
	}
	held, wit := heldBySession(c, a, o)
	if admits(a, held, role) {
		d.Outcome, d.Reason, d.Reader, d.User, d.Roles, d.Witness = "allow", "role", "person", r.Email, held, wit
		d.Rule = "allow/person"
		return d
	}
	deny("denied", "no_role", "deny/session", "role")
	d.MayRecheck = !r.Renewed
	return d
}

func reservedName(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "admin", "user", "guest":
		return true
	}
	return false
}

func refusalFor(problem string) string {
	if problem == "dot_segment" {
		return "dot_segment"
	}
	return "guard"
}
