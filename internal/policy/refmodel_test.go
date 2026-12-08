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
	"time"
)

// ---- the world the model speaks about ----------------------------------

type mApp struct {
	Name      string
	Hosts     []string
	Roles     []string // every declared role, the user role included
	CardRoles []string // the declared roles only a card can hold
}

func (a *mApp) declares(role string) bool { return slices.Contains(a.Roles, role) }
func (a *mApp) isCardRole(role string) bool {
	return slices.Contains(a.CardRoles, role)
}
func (a *mApp) serves(host string) bool { return host != "" && slices.Contains(a.Hosts, host) }

// Grant kinds, as the documents name them (design-docs/who-can-reach-what.md).
const (
	gkPerson  = "person"
	gkList    = "list"
	gkDomain  = "domain"
	gkNetwork = "network"
	gkGuests  = "guests"
)

type mGrant struct {
	App, Role, Kind, Ref string
	// Until ends a person grant; zero means it never ends. Only a person
	// grant is given an end (the documents give no end to the others).
	Until time.Time
}

// current: "a person assignment counts until its end". AMBIGUOUS at the
// instant of the end itself: the model reads the end as the first instant
// the grant no longer counts.
func (g mGrant) current(now time.Time) bool { return g.Until.IsZero() || now.Before(g.Until) }

const (
	rkNone = iota
	rkStaff
	rkMember
	rkGuest
	rkCard
	rkUnknown
	rkSmoke
)

type mReader struct {
	Kind  int
	Email string // or a card's label
	Lists []string
	Addr  netip.Addr
	// Marker words the session's groups also carry (user, admin, guest).
	// The model never looks at them: they are not lists.
	Markers []string
	// The card, for a card session. HasCard false means the role data holds
	// no card by the session's card ID.
	HasCard    bool
	CardApp    string
	CardRole   string
	CardActive bool
	Renewed    bool
}

type mGuard struct {
	Named      bool
	App, Role  string // Role "" means the user role
	Host       string
	Person     bool
	DotSegment bool
	OlderGuard bool
}

type Case struct {
	Now         time.Time
	Apps        []mApp
	Domains     map[string][]string // domain group -> domains
	Networks    map[string][]netip.Prefix
	Grants      []mGrant
	Reader      mReader
	Guard       mGuard
	Unavailable bool
}

func (c Case) app(name string) *mApp {
	for i := range c.Apps {
		if c.Apps[i].Name == name {
			return &c.Apps[i]
		}
	}
	return nil
}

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
func StaffOnlyLists(gs []mGrant) map[string]bool {
	out := map[string]bool{}
	for _, g := range gs {
		if g.Kind == gkList && g.Role != "user" {
			out[g.Ref] = true
		}
	}
	return out
}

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
func (c Case) heldBySession(a *mApp, o opts) ([]string, []mGrant) {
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
		if g.App != a.Name || !a.declares(g.Role) || a.isCardRole(g.Role) {
			continue // another app, a retired role, or a card role: nothing
		}
		switch g.Kind {
		case gkPerson:
			if g.Ref == email && (g.current(c.Now) || o.ignoreExpiry) {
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
func (c Case) networkRoles(a *mApp) ([]string, []mGrant) {
	var wit []mGrant
	for _, g := range c.Grants {
		if g.App == a.Name && g.Kind == gkNetwork && g.Role == "user" && a.declares("user") && inNetwork(c, g.Ref, c.Reader.Addr) {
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
	if role == "user" || a.isCardRole(role) {
		for _, h := range held {
			if !a.isCardRole(h) {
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
func (c Case) guardProblem() string {
	g := c.Guard
	role := g.Role
	if role == "" {
		role = "user"
	}
	a := c.app(g.App)
	if g.OlderGuard || a == nil || !a.declares(role) || !a.serves(g.Host) {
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
	problem := c.guardProblem()
	a := c.app(g.App)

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
		if a.declares(r.CardRole) && (r.CardRole == "user" || a.isCardRole(r.CardRole)) {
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
		held, wit := c.networkRoles(a)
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
	held, wit := c.heldBySession(a, o)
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
