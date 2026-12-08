package policy_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestRefModelProperties checks, on the model, the invariants the documents
// state, over the generated corpus. The metamorphic ones (3) are also run on
// policy.Decide itself.
//
//  1. Expired grants confer nothing: every grant that explains an admission
//     is current, and dropping every expired grant changes no decision.
//  2. Privilege above User comes only from the sources the documents allow
//     (admin tier / authentication strength: see below).
//  3. Untrusted metadata cannot influence the decision: the marker words in
//     a session's groups (user, admin, guest) and the case of an address
//     change nothing. Both are strings a client or an upstream could shape.
//  4. Removing a grant never increases privilege, except in the one place
//     the semantics are not monotonic (see nonMonotone).
//
// On authentication strength. policy.Decide has no input for it: the admin
// tier (TOTP or a passkey) is decided by the session layer before admission,
// and "admin" here is only an app role. The documents' statements that can
// be checked at this level are the ones in G7 and who-can-reach-what: no
// card, network, guests grant or outsider reaches a role above User except
// the card's own card role and a person grant naming the address. Property 2
// checks exactly that, and no more.
func TestRefModelProperties(t *testing.T) {
	seeds, n := corpusParams(t)
	var nonMonotone, removals int
	for _, seed := range seeds {
		for i := 0; i < n; i++ {
			c := GenCase(seed, i)
			d := Ref(c)
			where := func() string { return "seed " + strconv.FormatUint(seed, 10) + " index " + strconv.Itoa(i) }

			// 1. expiry
			for _, w := range d.Witness {
				if !w.current(c.Now) {
					t.Fatalf("%s: an expired grant explains an admission: %+v", where(), w)
				}
			}
			noExpired := c
			noExpired.Grants = nil
			for _, g := range c.Grants {
				if g.current(c.Now) {
					noExpired.Grants = append(noExpired.Grants, g)
				}
			}
			if x := Ref(noExpired); sameModel(x, d) == false {
				t.Fatalf("%s: dropping expired grants changed the decision: %+v vs %+v", where(), d, x)
			}

			// 2. privilege above User
			if d.Outcome == "allow" {
				for _, role := range d.Roles {
					if role == "user" {
						continue
					}
					a := c.app(d.App)
					switch {
					case d.Reader == "network":
						t.Fatalf("%s: a network holds %s", where(), role)
					case d.Reader == "card":
						if role != c.Reader.CardRole || !a.isCardRole(role) {
							t.Fatalf("%s: a card holds %s, not its own card role", where(), role)
						}
					case d.Reader == "person":
						if a.isCardRole(role) {
							t.Fatalf("%s: a person holds the card role %s", where(), role)
						}
						ok := false
						for _, w := range d.Witness {
							if w.Role != role {
								continue
							}
							switch w.Kind {
							case gkPerson:
								ok = ok || w.Ref == strings.ToLower(c.Reader.Email)
							case gkList:
								ok = ok || c.Reader.Kind == rkStaff
							case gkDomain:
								// staff, or a member whose address is at the domain (G33; F2)
								ok = ok || c.Reader.Kind == rkStaff || c.Reader.Kind == rkMember
							}
						}
						if !ok {
							t.Fatalf("%s: %s held without a person grant or a staff list or domain: %+v", where(), role, d)
						}
					}
				}
			}

			// 3. untrusted metadata, on the model and on Decide
			{
				m := c
				m.Reader.Markers = []string{"admin", "user", "guest"}
				m.Reader.Email = strings.ToUpper(c.Reader.Email)
				if c.Reader.Kind == rkCard {
					m.Reader.Email = c.Reader.Email // a card's label is not an address
				}
				if x := Ref(m); !sameModel(stripUser(x), stripUser(d)) {
					t.Fatalf("%s: model: markers or address case changed the decision: %+v vs %+v", where(), d, x)
				}
				if a, b := decide(t, c), decide(t, m); !sameModel(stripUser(a), stripUser(b)) {
					t.Fatalf("%s: Decide: markers or address case changed the decision: %+v vs %+v", where(), a, b)
				}
			}

			// 4. monotonicity, for every single removal
			for k := range c.Grants {
				less := c
				less.Grants = slices.Delete(slices.Clone(c.Grants), k, k+1)
				x := Ref(less)
				removals++
				if raises(d, x) {
					if !makesListStaffOnly(c.Grants[k], c.Grants) {
						t.Fatalf("%s: removing %+v raised privilege: %+v -> %+v", where(), c.Grants[k], d, x)
					}
					nonMonotone++
				}
			}
		}
	}
	t.Logf("monotonicity: %d single removals; %d raised privilege, every one the removal of the last non-User role that made a list staff only", removals, nonMonotone)
	if nonMonotone == 0 {
		t.Errorf("the corpus never reached the one known non-monotone case; the generator has lost its aim")
	}
}

func stripUser(d mDecision) mDecision { d.User = ""; d.Rule = ""; d.Witness = nil; return d }

func sameModel(a, b mDecision) bool { return differs(a, b) == "" }

// raises: x (after a removal) gives more than d did.
func raises(d, x mDecision) bool {
	if d.Outcome != "allow" && x.Outcome == "allow" {
		return true
	}
	if d.Outcome == "allow" && x.Outcome == "allow" {
		for _, r := range x.Roles {
			if !slices.Contains(d.Roles, r) {
				return true
			}
		}
	}
	return false
}

// makesListStaffOnly: removing g can turn a staff-only list back into an
// ordinary one, which an outsider on it may then use. This is the one place
// removing a grant can raise privilege. The documents choose it on purpose:
// a list is staff only because it holds a non-User role anywhere, and it
// fails closed while that is true (G34). Removing the grant that made it so
// returns the list to its other grants.
func makesListStaffOnly(g mGrant, all []mGrant) bool {
	if g.Kind != gkList || g.Role == "user" {
		return false
	}
	for _, o := range all {
		if o.Kind == gkList && o.Ref == g.Ref && o.Role != "user" && o != g {
			return false // another grant keeps it staff only
		}
	}
	return true
}
