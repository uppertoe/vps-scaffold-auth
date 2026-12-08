package policy_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestRefModelProperties checks, on the model, the invariants the documents
// state, over the generated corpus. The metamorphic ones (3, 4) are also run
// on policy.Decide itself.
//
//  1. Expired grants confer nothing: every grant that explains an admission
//     is current, and dropping every expired grant changes no decision.
//  2. Privilege above User comes only from the sources the documents allow
//     (admin tier / authentication strength: see below).
//  3. Untrusted metadata cannot influence the decision: the marker words in
//     a session's groups (user, admin, guest) and the case of an address
//     change nothing. Both are strings a client or an upstream could shape.
//  4. Removing a grant never increases privilege, on the model and on
//     Decide, except where the removed grant is a list's and the reader is an
//     outsider on that list: there the reader must be on the list and every
//     gained role must come from it (the shape is filtered until the new evaluator ships: see the comment at the filter).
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
	var filtered, removals int
	for _, seed := range seeds {
		for i := 0; i < n; i++ {
			c := GenCase(seed, i)
			d := Ref(c)
			where := func() string { return "seed " + strconv.FormatUint(seed, 10) + " index " + strconv.Itoa(i) }

			// 1. expiry
			for _, w := range d.Witness {
				if !w.Current(c.Now) {
					t.Fatalf("%s: an expired grant explains an admission: %+v", where(), w)
				}
			}
			noExpired := c
			noExpired.Grants = nil
			for _, g := range c.Grants {
				if g.Current(c.Now) {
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
					a := c.AppNamed(d.App)
					switch {
					case d.Reader == "network":
						t.Fatalf("%s: a network holds %s", where(), role)
					case d.Reader == "card":
						if role != c.Reader.CardRole || !a.IsCardRole(role) {
							t.Fatalf("%s: a card holds %s, not its own card role", where(), role)
						}
					case d.Reader == "person":
						if a.IsCardRole(role) {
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

			// 4. monotonicity, for every single removal, on the model and on Decide
			dd := decide(t, c)
			for k := range c.Grants {
				less := c
				less.Grants = slices.Delete(slices.Clone(c.Grants), k, k+1)
				removed := c.Grants[k]
				for _, side := range []struct {
					name          string
					before, after mDecision
				}{{"model", d, Ref(less)}, {"Decide", dd, decide(t, less)}} {
					removals++
					if (removed.Kind == gkNetwork || removed.Kind == gkGuests) && removed.Role != "user" && !sameModel(side.before, side.after) {
						// 6b. The store refuses such a grant (TestStoreRefusesNetworkAndGuestsAboveUser),
						// so a stray one gives nothing and its removal changes nothing.
						t.Fatalf("%s: %s: removing %+v changed the decision: %+v -> %+v", where(), side.name, removed, side.before, side.after)
					}
					if !raises(side.before, side.after) {
						continue
					}
					// Removal raised privilege. Say what happened, without judging it:
					// the reader is an outsider on the list the removed grant named,
					// and every role gained is held through that list.
					if removed.Kind != gkList || !(c.Reader.Kind == rkGuest || c.Reader.Kind == rkMember) || !slices.Contains(c.Reader.Lists, removed.Ref) {
						t.Fatalf("%s: %s: removing %+v raised privilege, and the reader is not an outsider on that list: %+v -> %+v", where(), side.name, removed, side.before, side.after)
					}
					for _, role := range side.after.Roles {
						if slices.Contains(side.before.Roles, role) {
							continue
						}
						if !slices.ContainsFunc(less.Grants, func(o mGrant) bool {
							return o.Kind == gkList && o.Ref == removed.Ref && o.App == c.Guard.App && o.Role == role
						}) {
							t.Fatalf("%s: %s: removing %+v gained %s, which does not come from that list: %+v -> %+v", where(), side.name, removed, role, side.before, side.after)
						}
					}
					// Filtered, by the owner's decision of 8 December 2026: staff-only is
					// to be declared on the list and not derived from the roles it holds
					// (design-docs/proposals/admin-simplification.md), so that removing a
					// grant can only take access away. Until the new evaluator ships this
					// shape is counted and left out; remove this filter when it does.
					// No rule about the old behaviour is encoded.
					filtered++
				}
			}
		}
	}
	t.Logf("monotonicity: %d single removals (model and Decide); %d raised privilege in the filtered shape and were left out", removals, filtered)
}

func stripUser(d mDecision) mDecision {
	d.User = ""
	d.Groups = ""
	d.Rule = ""
	d.Witness = nil
	return d
}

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
