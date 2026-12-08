package refgen

// The reference rules for who is staff (G33) and which lists are staff only
// (G34), written from docs/assumptions/G33.md and G34.md and nothing else.
// The server tests run them differentially against the gateway's own
// computation; the policy tests feed Decide the staff-only lists from here.

import (
	"math/rand/v2"
	"slices"
	"strings"
)

// Canon is a group's canonical name: trimmed, and with A to Z folded to a to
// z and nothing else (not Unicode: the Kelvin sign stays as it is), which is
// what the store's NOCASE collation makes equal. The store folds a name on
// the way in, so every stored name is canonical.
func Canon(name string) string {
	b := []byte(strings.TrimSpace(name))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// StaffOnlyLists are the lists that hold any app role other than User, for
// an app or role the manifest declares or not, a card role included (G34).
// The keys are the lists' canonical names.
func StaffOnlyLists(as []Grant) map[string]bool {
	out := map[string]bool{}
	for _, a := range as {
		if a.Kind == GkList && a.Role != "user" {
			out[Canon(a.Ref)] = true
		}
	}
	return out
}

// Refused says which groups an outsider may not be made a member of: the
// staff-only lists and every group a staff-only list includes, directly or
// through other groups (G34). While the role data has never been read, or the
// includes cannot be read, every group is refused (All).
type Refused struct {
	All    bool
	Groups map[string]bool
}

// StaffOnly works out the refused groups. includes maps a group to the
// groups it includes, so every member of an included group is a member of
// the group. Group names are compared lower case.
func StaffOnly(as []Grant, includes map[string][]string, loaded bool) Refused {
	if !loaded {
		return Refused{All: true}
	}
	out := Refused{Groups: map[string]bool{}}
	var frontier []string
	for l := range StaffOnlyLists(as) {
		out.Groups[l] = true
		frontier = append(frontier, l)
	}
	for len(frontier) > 0 {
		g := frontier[0]
		frontier = frontier[1:]
		for _, inc := range includes[g] {
			inc = Canon(inc)
			if !out.Groups[inc] {
				out.Groups[inc] = true
				frontier = append(frontier, inc)
			}
		}
	}
	return out
}

// Refuses reports whether group is refused to an outsider.
func (r Refused) Refuses(group string) bool {
	return r.All || r.Groups[Canon(group)]
}

// StaffWorld is the role data the staff rules read.
type StaffWorld struct {
	Admins  []string
	Apps    []App
	Domains map[string][]string // domain group -> its domains, lower case
	Grants  []Grant
}

// holdsAppWideRole: the domain group holds at least one role the manifest
// declares, in an app that is not a @tenant app, that is not a card role.
// Anything else (an app or role the manifest does not declare, a card role,
// a role of a @tenant app) makes nobody staff (G33).
func (w StaffWorld) holdsAppWideRole(group string) bool {
	for _, g := range w.Grants {
		if g.Kind != GkDomain || g.Ref != group {
			continue
		}
		for i := range w.Apps {
			a := &w.Apps[i]
			if a.Name == g.App && !a.Tenant && a.Declares(g.Role) && !a.IsCardRole(g.Role) {
				return true
			}
		}
	}
	return false
}

// IsStaff reports whether the address is staff: an administrator in
// ADMIN_EMAILS, or an address at a domain of a domain group that holds an
// app-wide role (G33). While the role data has never been read, only the
// administrators are known.
func (w StaffWorld) IsStaff(email string, loaded bool) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	for _, a := range w.Admins {
		if strings.ToLower(strings.TrimSpace(a)) == email && email != "" {
			return true
		}
	}
	if !loaded {
		return false
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at == len(email)-1 {
		return false
	}
	domain := email[at+1:]
	for group, ds := range w.Domains {
		if slices.Contains(ds, domain) && w.holdsAppWideRole(group) {
			return true
		}
	}
	return false
}

func reserved(g string) bool {
	switch Canon(g) {
	case "admin", "user", "guest":
		return true
	}
	return false
}

// WithoutStaffOnlyForOutsider is a session's groups as an outsider keeps
// them: an outsider is a guest session or an address that is not staff, and
// loses every staff-only list; the tier tokens stay. Anyone else keeps all.
// While the role data has never been read, an outsider keeps no list.
func (w StaffWorld) WithoutStaffOnlyForOutsider(email, tier string, groups []string, includes map[string][]string, loaded bool) []string {
	if len(groups) == 0 || (tier != "guest" && w.IsStaff(email, loaded)) {
		return groups
	}
	lists := StaffOnlyLists(w.Grants)
	var out []string
	for _, g := range groups {
		n := Canon(g)
		switch {
		case reserved(g):
			out = append(out, g)
		case !loaded || lists[n]:
		default:
			out = append(out, g)
		}
	}
	return out
}

// StaffCase is a generated world for the staff rules: domain groups holding
// roles of every kind (app-wide, @tenant, card, undeclared), lists holding
// roles above User, includes between lists, and addresses to ask about.
type StaffCase struct {
	StaffWorld
	DomainGroups []string // in creation order
	Lists        []string
	Includes     [][2]string // group, included (the store may refuse one)
	Emails       []string
	Groups       []string // a session's groups
	Lookalikes   []string // look-alikes of a list or domain group's name, which no group holds (see Lookalike)
}

func StaffApps() []App {
	return []App{
		{Name: "lab", Hosts: []string{"lab.example.com"}, Roles: []string{"user", "editor", "admin", "emergency", "kiosk"}, CardRoles: []string{"emergency", "kiosk"}},
		{Name: "ledger", Hosts: []string{"ledger.example.com"}, Roles: []string{"user", "editor"}, Tenant: true},
		{Name: "shop", Hosts: []string{"shop.example.com"}, Roles: []string{"user", "admin"}},
	}
}

// GenStaffCase builds case i of seed. Names are lower case, as the admin
// pages store them.
func GenStaffCase(seed uint64, i int) StaffCase {
	r := rand.New(rand.NewPCG(seed^0x57aff, uint64(i)))
	c := StaffCase{DomainGroups: []string{"dg1", "dg2", "dg3", "dg4"}, Lists: []string{"l1", "l2", "l3", "l4", "l5"}}
	c.Apps = StaffApps()
	c.Admins = []string{"boss@admin.example", " Chief@Admin.Example "}
	c.Domains = map[string][]string{}
	all := []string{"a.example", "b.example", "c.example", "d.example", "e.example", "sub.a.example"}
	for _, g := range c.DomainGroups {
		var ds []string
		for _, d := range all {
			if chance(r, 0.25) {
				ds = append(ds, d)
			}
		}
		c.Domains[g] = ds
	}
	roles := []struct{ app, role string }{
		{"lab", "user"}, {"lab", "editor"}, {"lab", "admin"}, {"lab", "emergency"}, {"lab", "kiosk"}, // app-wide and card
		{"ledger", "user"}, {"ledger", "editor"}, // @tenant
		{"shop", "user"}, {"shop", "admin"},
		{"ghost", "user"}, {"lab", "retired"}, // undeclared app, undeclared role
	}
	for _, g := range c.DomainGroups {
		for k := r.IntN(3); k > 0; k-- {
			x := roles[r.IntN(len(roles))]
			if chance(r, 0.5) { // aim at the cases the rule turns on
				x = pick(r, []struct{ app, role string }{{"ledger", "user"}, {"ledger", "editor"}, {"lab", "emergency"}, {"lab", "kiosk"}, {"ghost", "user"}})
			}
			c.Grants = append(c.Grants, Grant{App: x.app, Role: x.role, Kind: GkDomain, Ref: g})
		}
	}
	for _, l := range c.Lists {
		for k := r.IntN(3); k > 0; k-- {
			x := roles[r.IntN(len(roles))]
			c.Grants = append(c.Grants, Grant{App: x.app, Role: x.role, Kind: GkList, Ref: l})
		}
	}
	// Grants that make nobody staff and no list staff only.
	c.Grants = append(c.Grants,
		Grant{App: "lab", Role: "admin", Kind: GkPerson, Ref: "p@a.example"},
		Grant{App: "lab", Role: "user", Kind: GkNetwork, Ref: "ward"},
		Grant{App: "shop", Role: "user", Kind: GkGuests})
	for k := r.IntN(6); k > 0; k-- {
		c.Includes = append(c.Includes, [2]string{pick(r, c.Lists), pick(r, c.Lists)})
	}
	for _, d := range append(all, "x.example", "admin.example") {
		for _, u := range []string{"sam", "Sam", "SAM"} {
			if chance(r, 0.15) {
				c.Emails = append(c.Emails, u+"@"+d)
			}
		}
	}
	c.Emails = append(c.Emails, "boss@admin.example", "CHIEF@admin.example", "chief@admin.example ", "sam@", "@a.example", "noat", "", "sam@sub.sub.a.example", "sam@xa.example")
	for _, g := range append(append([]string{"user", "admin", "guest", "Admin"}, c.Lists...), c.DomainGroups...) {
		if chance(r, 0.5) {
			c.Groups = append(c.Groups, g)
		}
	}
	c.addLookalikes(seed, i)
	return c
}

// addLookalikes adds the lists "kitchen" and "senior" and the domain group
// "kstaff", with roles, and the names that a Unicode fold would take for
// them. It draws from its own stream, so the cases above are unchanged. A
// look-alike names no group at all: it is refused to nobody, it holds
// nothing and it stays in a session's groups.
func (c *StaffCase) addLookalikes(seed uint64, i int) {
	r := rand.New(rand.NewPCG(seed^0x100c, uint64(i)))
	c.Lists = append(c.Lists, "kitchen", "senior")
	c.DomainGroups = append(c.DomainGroups, "kstaff")
	c.Domains["kstaff"] = []string{"k.example"}
	c.Grants = append(c.Grants, Grant{App: "lab", Role: pick(r, []string{"user", "editor", "kiosk"}), Kind: GkDomain, Ref: "kstaff"})
	for _, l := range []string{"kitchen", "senior"} {
		c.Grants = append(c.Grants, Grant{App: "lab", Role: pick(r, []string{"user", "user", "editor", "emergency"}), Kind: GkList, Ref: l})
	}
	c.Emails = append(c.Emails, "sam@k.example", "Sam@K.EXAMPLE")
	for _, n := range []string{"kitchen", "senior", "kstaff"} {
		for k := 0; k < 3; k++ {
			l, _ := Lookalike(r, n)
			c.Lookalikes = append(c.Lookalikes, l)
		}
		if chance(r, 0.6) {
			c.Groups = append(c.Groups, c.Lookalikes[len(c.Lookalikes)-1-r.IntN(3)])
		}
	}
	for _, g := range []string{"kitchen", "senior", "Kitchen", "SENIOR"} {
		if chance(r, 0.5) {
			c.Groups = append(c.Groups, g)
		}
	}
}
