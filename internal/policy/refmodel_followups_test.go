package policy_test

// Follow-ups to the reference model from the semantic review: mixed-case
// list names (6a), the store's refusals that the model relies on (6b), and
// a domain group whose roles make nobody staff (F2).

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
	"github.com/uppertoe/vps-scaffold-auth/internal/testkit/refgen"
)

// 6a. A group's name is folded (A to Z only) at the store boundary, and
// policy folds a session's lists the same way (authz.CanonicalGroupName). The
// model and the adapter do the same, so a list spelt in mixed case on either
// side is one list.
func TestDifferentialMixedCaseListNames(t *testing.T) {
	seeds, n := corpusParams(t)
	var first string
	count := 0
	for _, seed := range seeds {
		for i := 0; i < n; i++ {
			c := refgen.GenCaseMixed(seed, i)
			want, got := Ref(c), decide(t, c)
			if diff := differs(want, got); diff != "" {
				if count++; count == 1 {
					m := minimise(t, c)
					first = fmt.Sprintf("seed=%d index=%d: %s\n%s  model:  %+v\n  Decide: %+v", seed, i, differs(Ref(m), decide(t, m)), describeCase(m), Ref(m), decide(t, m))
				}
			}
		}
	}
	if count > 0 {
		t.Fatalf("%d diverging cases. First, minimised:\n%s", count, first)
	}
}

// 6b. A network or guests grant identifies nobody, so the store gives it only
// the User role and no end; a list or domain-group grant has no end either.
// The model relies on this: it ignores a network or guests grant above User.
func TestStoreRefusesNetworkAndGuestsAboveUser(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.CreateGroupOfKind(ctx, "team", "", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateGroupOfKind(ctx, "dom", "", store.GroupKindDomain); err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(time.Hour)
	for _, k := range []struct{ kind, ref string }{
		{store.AssignNetwork, "ward"}, {store.AssignGuests, ""}, {store.AssignList, "team"}, {store.AssignDomainGroup, "dom"},
	} {
		for _, role := range []string{"user", "editor", "admin", "emergency", "retired"} {
			for _, until := range []time.Time{{}, end} {
				a := store.RoleAssignment{App: "lab", Role: role, Kind: k.kind, Ref: k.ref, Until: until}
				err := st.ApplyRoleChanges(ctx, []store.RoleAssignment{a}, nil, nil)
				aboveUser := (k.kind == store.AssignNetwork || k.kind == store.AssignGuests) && role != "user"
				switch {
				case !until.IsZero() || aboveUser:
					if err != store.ErrInvalidAssignment {
						t.Errorf("%s %q until %v: error %v, want the store to refuse it", k.kind, role, !until.IsZero(), err)
					}
				case err != nil:
					t.Errorf("%s %q: refused: %v", k.kind, role, err)
				}
			}
		}
	}
}

// F2. A domain group makes its addresses staff only by holding a role the
// manifest declares in an app that is not a @tenant app, and that is not a
// card role. A member at the domain of a group that holds roles of neither
// kind keeps the member tier, and Decide gives them nothing from the group:
// no role above User in any app, and no role at all in the @tenant app.
func TestMemberAtDomainOfGroupHoldingOnlyTenantOrCardRoles(t *testing.T) {
	base := func() Case {
		c := refgen.GenCase(1, 0)
		c.Apps = append(c.Apps, mApp{Name: "ledger", Hosts: []string{"ledger.example.com"}, Roles: []string{"user", "editor"}, Tenant: true})
		c.Grants = []mGrant{
			{App: "ledger", Role: "editor", Kind: gkDomain, Ref: "staffgroup"}, // only a @tenant role
			{App: "lab", Role: "emergency", Kind: gkDomain, Ref: "partners"},   // only a card role
		}
		c.Unavailable = false
		c.Reader = mReader{Kind: rkMember, Email: "sam@staff.example", Lists: []string{"team"}, Markers: []string{"user"}}
		return c
	}
	for _, email := range []string{"sam@staff.example", "Sam@STAFF.example", "pat@partner.example", "mo@outside.example"} {
		for _, app := range []string{"lab", "other", "shop"} {
			for _, role := range []string{"", "editor", "admin", "emergency", "kiosk"} {
				c := base()
				c.Reader.Email = email
				c.Guard = mGuard{Named: true, App: app, Role: role, Host: c.AppNamed(app).Hosts[0]}
				d := decide(t, c)
				if d.Outcome == "allow" || len(d.Roles) > 0 {
					t.Errorf("%s at %s/%q: Decide admitted a member through a group that makes nobody staff: %+v", email, app, role, d)
				}
				if m := Ref(c); differs(m, d) != "" {
					t.Errorf("%s at %s/%q: model and Decide differ: %s", email, app, role, differs(m, d))
				}
			}
		}
		// The @tenant app: nothing app-wide gives a role there.
		c := base()
		c.Reader.Email = email
		c.Guard = mGuard{Named: true, App: "ledger", Role: "editor", Host: "ledger.example.com"}
		d := decide(t, c)
		if d.Outcome == "allow" || len(d.Roles) > 0 || d.Reason != "no_workspace" {
			t.Errorf("%s at ledger/editor: %+v, want a refusal with no workspace", email, d)
		}
	}
	// With a User grant of its own the same member holds User and nothing
	// more: the @tenant and card roles of the group add nothing to it.
	c := base()
	c.Grants = append(c.Grants, mGrant{App: "lab", Role: "user", Kind: gkDomain, Ref: "empty"}, mGrant{App: "lab", Role: "user", Kind: gkPerson, Ref: "sam@staff.example"})
	c.Guard = mGuard{Named: true, App: "lab", Host: "lab.example.com"}
	if d := decide(t, c); d.Outcome != "allow" || fmt.Sprint(d.Roles) != "[user]" || d.Reader != "person" {
		t.Errorf("a member with a User grant: %+v, want User alone", d)
	}
}

// The same, over the generated corpus: the corpus's members given a domain
// group's @tenant-only and card-only roles never gain a role through them,
// and the model agrees with Decide.
func TestGeneratedMembersGainNothingFromTenantOrCardOnlyGroups(t *testing.T) {
	seeds, n := corpusParams(t)
	n = min(n, 5000)
	extra := []mGrant{
		{Role: "editor", Kind: gkDomain, Ref: "staffgroup"},
		{Role: "emergency", Kind: gkDomain, Ref: "partners"},
	}
	for _, seed := range seeds {
		for i := 0; i < n; i++ {
			c := refgen.GenCase(seed, i)
			if c.Reader.Kind != rkMember {
				continue
			}
			c.Apps = append(c.Apps, mApp{Name: "ledger", Hosts: []string{"ledger.example.com"}, Roles: []string{"user", "editor"}, Tenant: true})
			plain := c
			plain.Grants = append([]mGrant(nil), c.Grants...)
			ledger, lab := extra[0], extra[1]
			ledger.App, lab.App = "ledger", "lab"
			c.Grants = append(append([]mGrant(nil), c.Grants...), ledger, lab)
			if differs(Ref(c), decide(t, c)) != "" {
				t.Fatalf("seed %d index %d: model and Decide differ: %s", seed, i, differs(Ref(c), decide(t, c)))
			}
			if a, b := decide(t, plain), decide(t, c); c.Guard.App != "ledger" && differs(a, b) != "" {
				t.Fatalf("seed %d index %d: the tenant-only and card-only grants changed the decision: %s", seed, i, differs(a, b))
			}
		}
	}
}

// Look-alike names: a name a fuller Unicode fold would take for an ASCII one
// is a different name. The model, Decide and the gateway's fold agree on it,
// so it grants nothing that the ASCII name grants. The corpus must also be
// sensitive to the difference: with each look-alike replaced by the ASCII
// letter it resembles, some cases must decide differently.
func TestDifferentialLookalikeListNames(t *testing.T) {
	seeds, n := corpusParams(t)
	var first string
	count, sensitive := 0, 0
	for _, seed := range seeds {
		for i := 0; i < n; i++ {
			c := refgen.GenCaseLookalike(seed, i)
			want, got := Ref(c), decide(t, c)
			if diff := differs(want, got); diff != "" {
				if count++; count == 1 {
					m := minimise(t, c)
					first = fmt.Sprintf("seed=%d index=%d: %s\n%s  model:  %+v\n  Decide: %+v", seed, i, differs(Ref(m), decide(t, m)), describeCase(m), Ref(m), decide(t, m))
				}
			}
			if i%20 == 0 { // the sensitivity check, on a sample
				if f := asciiFolded(c); differs(Ref(f), want) != "" {
					sensitive++
				}
			}
		}
	}
	if count > 0 {
		t.Fatalf("%d diverging cases. First, minimised:\n%s", count, first)
	}
	if sensitive == 0 {
		t.Error("no case decides differently when its look-alikes are read as ASCII: the corpus proves nothing")
	}
}

// asciiFolded reads every look-alike in c's list and domain-group names as
// the ASCII letter it resembles, as a Unicode fold would.
func asciiFolded(c Case) Case {
	f := func(n string) string {
		var b strings.Builder
		for _, r := range n {
			switch r {
			case 'K':
				r = 'k'
			case 'ſ', 'Ｓ', 'ｓ':
				r = 's'
			case 'İ', 'Ｉ':
				r = 'i'
			case 'Ｔ', 'ｔ':
				r = 't'
			}
			b.WriteRune(r)
		}
		return b.String()
	}
	c.Grants = slices.Clone(c.Grants)
	for k := range c.Grants {
		if c.Grants[k].Kind == gkList || c.Grants[k].Kind == gkDomain {
			c.Grants[k].Ref = f(c.Grants[k].Ref)
		}
	}
	c.Reader.Lists = slices.Clone(c.Reader.Lists)
	for k := range c.Reader.Lists {
		c.Reader.Lists[k] = f(c.Reader.Lists[k])
	}
	return c
}

// The reference fold and the production fold agree on look-alikes, and
// neither maps one to the ASCII name.
func TestCanonLookalikesAgreeAndStayDistinct(t *testing.T) {
	cases := []struct{ in, ascii string }{
		{"Kitchen", "kitchen"},
		{"KITCHEN", "kitchen"},
		{"ſenior", "senior"},
		{"Senİor", "senior"},
		{"senİor", "senior"},
		{"Ｔeam", "team"},
		{"ｔeam", "team"},
		{"Ｓenior", "senior"},
		{" Kitchen ", "kitchen"},
	}
	for _, c := range cases {
		a, b := authz.CanonicalGroupName(c.in), refgen.Canon(c.in)
		if a != b {
			t.Errorf("%q: CanonicalGroupName %q, Canon %q", c.in, a, b)
		}
		if a == c.ascii || b == c.ascii {
			t.Errorf("%q folds to the ASCII name %q", c.in, c.ascii)
		}
		if authz.CanonicalGroupName(c.ascii) != c.ascii || refgen.Canon(strings.ToUpper(c.ascii)) != c.ascii {
			t.Errorf("the ASCII name %q is not itself canonical", c.ascii)
		}
	}
	if authz.CanonicalGroupName("Kitchen") != "kitchen" {
		t.Error("an ASCII capital K does not fold")
	}
}
