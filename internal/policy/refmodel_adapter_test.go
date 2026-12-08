package policy_test

// The adapter turns a model Case into a policy.Input and policy.Decision
// into the model's vocabulary. It is the only place the model meets the
// implementation's types.

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/policy"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
	"github.com/uppertoe/vps-scaffold-auth/internal/testkit/refgen"
)

func manifestFor(t testing.TB, apps []mApp) roles.Manifest {
	return roles.ParseManifest(strings.NewReader(refgen.ManifestText(apps)), "example.com", func(f string, a ...any) { t.Fatalf("manifest: "+f, a...) })
}

var kindOf = map[int]policy.Kind{rkNone: policy.NoSession, rkStaff: policy.Staff, rkMember: policy.Member,
	rkGuest: policy.Guest, rkCard: policy.Card, rkUnknown: policy.Unknown, rkSmoke: policy.Smoke}

var assignKind = map[string]string{gkPerson: store.AssignPerson, gkList: store.AssignList,
	gkDomain: store.AssignDomainGroup, gkNetwork: store.AssignNetwork, gkGuests: store.AssignGuests}

func toInput(t testing.TB, c Case) policy.Input {
	var as []store.RoleAssignment
	for _, g := range c.Grants {
		ref := g.Ref
		if g.Kind == gkList || g.Kind == gkDomain {
			ref = refgen.Canon(ref) // the store folds a group's name on the way in
		}
		as = append(as, store.RoleAssignment{App: g.App, Role: g.Role, Kind: assignKind[g.Kind], Ref: ref, Until: g.Until})
	}
	r := c.Reader
	groups := append(slices.Clone(r.Markers), r.Lists...)
	rd := policy.Reader{Kind: kindOf[r.Kind], Email: r.Email, Groups: strings.Join(groups, ","), Addr: r.Addr, Renewed: r.Renewed}
	if r.Kind == rkCard && r.HasCard {
		rd.Card = &policy.CardState{App: r.CardApp, Role: r.CardRole, Active: r.CardActive}
	}
	g := c.Guard
	return policy.Input{
		Now: c.Now, RoleDataUnavailable: c.Unavailable,
		Guard:    policy.Guard{Named: g.Named, App: g.App, Role: g.Role, Person: g.Person, Host: g.Host, DotSegment: g.DotSegment, OlderGuard: g.OlderGuard},
		Reader:   rd,
		Manifest: manifestFor(t, c.Apps),
		Grants:   policy.Grants{Assignments: as, Domains: c.Domains, Networks: c.Networks, StaffOnly: refgen.StaffOnlyLists(c.Grants)},
	}
}

var outcomeName = map[policy.Outcome]string{policy.Allow: "allow", policy.SignIn: "sign_in", policy.Denied: "denied",
	policy.DeniedPersonOnly: "denied_person_only", policy.Unavailable: "unavailable"}

// fromDecision maps an implementation decision into the model's vocabulary.
func fromDecision(d policy.Decision) mDecision {
	m := mDecision{Outcome: outcomeName[d.Outcome], Reason: d.Reason, Reader: d.Reader, User: d.User,
		Roles: d.Roles, Groups: d.Groups, MayRecheck: d.MayRecheck, App: d.App, Role: d.Role}
	if d.Outcome > policy.ChooseWorkspace {
		m.Outcome = "?"
	}
	if d.Outcome == policy.ChooseWorkspace {
		m.Outcome = "choose_workspace"
	}
	for _, r := range d.Refusals {
		switch r.Kind {
		case policy.RefusedNoApp:
			m.Refusals = append(m.Refusals, "no_app")
		case policy.RefusedPersonOnly:
			m.Refusals = append(m.Refusals, "person_only")
		case policy.RefusedRole:
			m.Refusals = append(m.Refusals, "role")
		case policy.RefusedGuard:
			if r.Problem == policy.ProblemDotSegment {
				m.Refusals = append(m.Refusals, "dot_segment")
			} else {
				m.Refusals = append(m.Refusals, "guard")
			}
		}
	}
	return m
}

// differs says where the model and the implementation disagree, or "".
// The compared fields are the ones the handler acts on and logs, and the
// session's groups ("without the staff-only lists").
func differs(want, got mDecision) string {
	var d []string
	chk := func(name string, a, b any) {
		if fmt.Sprint(a) != fmt.Sprint(b) {
			d = append(d, fmt.Sprintf("%s: model %v, Decide %v", name, a, b))
		}
	}
	chk("outcome", want.Outcome, got.Outcome)
	chk("reason", want.Reason, got.Reason)
	chk("reader", want.Reader, got.Reader)
	chk("user", want.User, got.User)
	chk("roles", want.Roles, got.Roles)
	chk("groups", want.Groups, got.Groups)
	chk("mayRecheck", want.MayRecheck, got.MayRecheck)
	chk("refusals", want.Refusals, got.Refusals)
	if want.Outcome == "allow" {
		chk("app", want.App, got.App)
		chk("role", want.Role, got.Role)
	}
	return strings.Join(d, "; ")
}
