package refgen

// The structure-aware generator. It builds a valid world first (apps,
// domain groups, networks, lists), then valid and deliberately overlapping
// grants aimed at a reader, and only then perturbs expiry, membership,
// network, session state and the guard. Every case comes from
// rand.PCG(seed, index), so a seed and an index reproduce a case exactly.

import (
	"math/rand/v2"
	"net/netip"
	"strings"
	"time"
)

var GenNow = time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

func genWorld() Case {
	return Case{
		Now: GenNow,
		Apps: []App{
			{Name: "lab", Hosts: []string{"lab.example.com", "labs.example.com"}, Roles: []string{"user", "editor", "admin", "emergency", "kiosk"}, CardRoles: []string{"emergency", "kiosk"}},
			{Name: "other", Hosts: []string{"other.example.com"}, Roles: []string{"user", "editor"}},
			{Name: "shop", Hosts: []string{"shop.example.com"}, Roles: []string{"user"}},
		},
		Domains: map[string][]string{
			"staffgroup": {"staff.example", "outside.example"}, // stored lower case: the documents do not say whether the gateway folds a stored domain (see PR)
			"partners":   {"partner.example"},
			"empty":      {},
		},
		Networks: map[string][]netip.Prefix{
			"ward":   {netip.MustParsePrefix("10.0.0.0/8")},
			"clinic": {netip.MustParsePrefix("192.168.4.0/24"), netip.MustParsePrefix("2001:db8::/32")},
			"none":   nil,
		},
	}
}

var (
	genPeople  = []string{"sam@staff.example", "ada@staff.example", "mo@outside.example", "gil@gmail.example", "pat@partner.example", "kim@elsewhere.example", "lee@sub.staff.example", "ned@deep.sub.partner.example", "ivy@staff.example.au", "oz@xstaff.example"}
	genLists   = []string{"team", "senior", "ops", "rota"}
	genAddrs   = []string{"10.1.2.3", "10.0.0.0", "10.255.255.255", "11.0.0.0", "9.255.255.255", "192.168.4.7", "192.168.5.7", "192.0.2.7", "2001:db8::1", "2001:db9::1", "::ffff:10.1.2.3", "::ffff:192.0.2.7", ""}
	genNets    = []string{"ward", "clinic", "none", "nonesuch"}
	genDomains = []string{"staffgroup", "partners", "empty", "nonesuch"}
	genHosts   = []string{"lab.example.com", "labs.example.com", "other.example.com", "shop.example.com", "evil.example.com", ""}
	genMarkers = []string{"user", "admin", "guest"}
)

func pick[T any](r *rand.Rand, xs []T) T  { return xs[r.IntN(len(xs))] }
func chance(r *rand.Rand, p float64) bool { return r.Float64() < p }

// GenCase builds case i of seed.
func GenCase(seed uint64, i int) Case {
	r := rand.New(rand.NewPCG(seed, uint64(i)))
	c := genWorld()

	// 1. The reader, built to be consistent with its kind.
	rd := Reader{}
	switch x := r.IntN(100); {
	case x < 12:
		rd.Kind = RkNone
	case x < 38:
		rd.Kind = RkStaff
	case x < 52:
		rd.Kind = RkMember
	case x < 68:
		rd.Kind = RkGuest
	case x < 90:
		rd.Kind = RkCard
	case x < 95:
		rd.Kind = RkUnknown
	default:
		rd.Kind = RkSmoke
	}
	rd.Email = pick(r, genPeople)
	if rd.Kind == RkCard {
		rd.Email = "Card " + string(rune('A'+r.IntN(4)))
		rd.HasCard = chance(r, 0.93)
		rd.CardApp = pick(r, []string{"lab", "lab", "lab", "other", "shop"})
		rd.CardRole = pick(r, []string{"user", "user", "emergency", "kiosk", "editor", "retired"})
		rd.CardActive = chance(r, 0.85)
	}
	if rd.Kind == RkStaff || rd.Kind == RkMember || rd.Kind == RkGuest {
		for _, l := range genLists {
			if chance(r, 0.4) {
				rd.Lists = append(rd.Lists, l)
			}
		}
		rd.Renewed = chance(r, 0.3)
	}
	if rd.Kind == RkStaff || rd.Kind == RkMember || rd.Kind == RkGuest || rd.Kind == RkUnknown || rd.Kind == RkSmoke {
		for _, m := range genMarkers {
			if chance(r, 0.4) {
				rd.Markers = append(rd.Markers, m)
			}
		}
	}
	switch x := r.IntN(100); { // spelling: grants name an address in lower case
	case x < 8:
		rd.Email = strings.ToUpper(rd.Email[:1]) + rd.Email[1:]
	case x < 16:
		if rd.Kind != RkCard {
			if i := strings.IndexByte(rd.Email, '@'); i >= 0 {
				rd.Email = rd.Email[:i+1] + strings.ToUpper(rd.Email[i+1:]) // upper case in the domain part
			}
		}
	case x < 20:
		rd.Email = strings.ToUpper(rd.Email)
	}
	rd.Addr = netip.Addr{}
	if s := pick(r, genAddrs); s != "" {
		rd.Addr = netip.MustParseAddr(s)
	}
	c.Reader = rd

	// 2. The guard: mostly valid and at an app the grants will aim at.
	app := pick(r, c.Apps)
	g := Guard{Named: true, App: app.Name, Host: pick(r, app.Hosts)}
	if chance(r, 0.5) {
		g.Role = pick(r, app.Roles)
	}
	if chance(r, 0.15) {
		g.Person = true
	}
	// perturbations of the guard
	if chance(r, 0.04) {
		g.Named = false
	}
	if chance(r, 0.04) {
		g.App = "ghost"
	}
	if chance(r, 0.04) {
		g.Role = "nope"
	}
	if chance(r, 0.04) {
		g.Host = pick(r, genHosts)
	}
	g.DotSegment = chance(r, 0.04)
	g.OlderGuard = chance(r, 0.03)
	c.Guard = g

	// 3. Valid, overlapping grants. Each is first made valid for its kind;
	// most aim at the reader so that admissions are common.
	n := r.IntN(9)
	for k := 0; k < n; k++ {
		ga := app
		if chance(r, 0.2) {
			ga = pick(r, c.Apps)
		}
		gr := Grant{App: ga.Name, Kind: pick(r, []string{GkPerson, GkPerson, GkList, GkList, GkDomain, GkNetwork, GkGuests})}
		ordinary := []string{}
		for _, x := range ga.Roles {
			if !ga.IsCardRole(x) {
				ordinary = append(ordinary, x)
			}
		}
		gr.Role = pick(r, ordinary)
		switch gr.Kind {
		case GkPerson:
			gr.Ref = strings.ToLower(rd.Email)
			if rd.Kind == RkCard || chance(r, 0.3) {
				gr.Ref = strings.ToLower(pick(r, genPeople))
			}
		case GkList:
			gr.Ref = pick(r, genLists)
			if len(rd.Lists) > 0 && chance(r, 0.7) {
				gr.Ref = pick(r, rd.Lists)
			}
			if chance(r, 0.08) { // legacy data: a list named like a tier token
				gr.Ref = pick(r, genMarkers)
			}
		case GkDomain:
			gr.Ref = pick(r, genDomains)
		case GkNetwork:
			gr.Ref = pick(r, genNets)
			gr.Role = "user"
		case GkGuests:
			gr.Role = "user"
		}
		c.Grants = append(c.Grants, gr)
	}

	// 3b. Aimed grants, so that the rarer rules are decisive often enough:
	// the network at a person guard, a network for a request with no
	// session, and a domain group at a guest's own domain.
	if g.Person && (rd.Kind == RkStaff || rd.Kind == RkMember || rd.Kind == RkGuest) && chance(r, 0.4) {
		c.Grants = append(c.Grants, Grant{App: g.App, Role: "user", Kind: GkNetwork, Ref: "ward"})
		c.Reader.Addr = netip.MustParseAddr("10.1.2.3")
	}
	if rd.Kind == RkNone && chance(r, 0.4) {
		c.Grants = append(c.Grants, Grant{App: g.App, Role: "user", Kind: GkNetwork, Ref: "ward"})
		c.Reader.Addr = netip.MustParseAddr(pick(r, []string{"10.1.2.3", "10.0.0.0", "::ffff:10.1.2.3"}))
	}
	if rd.Kind == RkGuest && chance(r, 0.3) {
		c.Grants = append(c.Grants, Grant{App: g.App, Role: "user", Kind: GkDomain, Ref: pick(r, []string{"staffgroup", "partners"})})
		c.Reader.Email = pick(r, []string{"gil@staff.example", "pat@partner.example", "mo@outside.example", "lee@sub.staff.example"})
	}

	if (rd.Kind == RkStaff || rd.Kind == RkMember) && chance(r, 0.12) { // a subdomain of a role-holding domain
		c.Grants = append(c.Grants, Grant{App: g.App, Role: pick(r, []string{"user", "editor"}), Kind: GkDomain, Ref: pick(r, []string{"staffgroup", "partners"})})
		c.Reader.Email = pick(r, []string{"lee@sub.staff.example", "ned@deep.sub.partner.example", "LEE@SUB.STAFF.EXAMPLE", "ivy@staff.example.au", "oz@xstaff.example"})
	}
	if (rd.Kind == RkStaff || rd.Kind == RkMember || rd.Kind == RkGuest) && chance(r, 0.08) { // a tier word that is also a list name (legacy data)
		w := pick(r, genMarkers)
		c.Grants = append(c.Grants, Grant{App: g.App, Role: "user", Kind: GkList, Ref: w})
		c.Reader.Markers = append(c.Reader.Markers, w)
	}

	// 4. Perturbations: expiry (at, just before and just after the end),
	// grants of retired and card roles, a list that becomes staff only,
	// a network or guests grant given a role it may not hold.
	for k := range c.Grants {
		gr := &c.Grants[k]
		if gr.Kind == GkPerson && chance(r, 0.45) {
			gr.Until = GenNow.Add(pick(r, []time.Duration{-24 * time.Hour, -time.Hour, -time.Nanosecond, 0, time.Nanosecond, time.Minute, 24 * time.Hour, 24 * 365 * time.Hour}))
		}
		if chance(r, 0.04) {
			gr.Role = "retired"
		}
		if chance(r, 0.05) {
			if a := c.AppNamed(gr.App); a != nil && len(a.CardRoles) > 0 {
				gr.Role = pick(r, a.CardRoles)
			}
		}
		if (gr.Kind == GkNetwork || gr.Kind == GkGuests) && chance(r, 0.06) {
			gr.Role = "editor"
		}
		if chance(r, 0.03) {
			gr.App = "ghost"
		}
	}
	if chance(r, 0.15) { // Remove the reader's membership of a list its grants name.
		rd.Lists = nil
		c.Reader = rd
	}
	c.Unavailable = chance(r, 0.04)
	return c
}

// GenCaseMixed is GenCase with some list names spelled in mixed case, in the
// grants that name them and in the reader's lists alike, as a store that
// kept a group's name as it was typed would hold them. The admin pages store
// every group lower case, so the default corpus never holds one.
func GenCaseMixed(seed uint64, i int) Case {
	c := GenCase(seed, i)
	r := rand.New(rand.NewPCG(seed^0xca5e, uint64(i)))
	spelt := map[string]string{}
	spell := func(n string) string {
		if reservedWord(n) {
			return n
		}
		if _, ok := spelt[n]; !ok {
			spelt[n] = n
			if chance(r, 0.6) {
				spelt[n] = strings.ToUpper(n[:1]) + n[1:]
			}
		}
		return spelt[n]
	}
	for k := range c.Grants {
		if c.Grants[k].Kind == GkList {
			c.Grants[k].Ref = spell(c.Grants[k].Ref)
		}
	}
	for k := range c.Reader.Lists {
		c.Reader.Lists[k] = spell(c.Reader.Lists[k])
	}
	return c
}

func reservedWord(s string) bool { return reserved(s) }

// Lookalikes are the names a fuller Unicode fold would take for an ASCII
// name: the Kelvin sign (U+212A, folds to "k"), the long s (U+017F, folds to
// "s"), the dotted capital I (U+0130, lower-cases to "i" and a combining dot)
// and full-width letters (U+FF34 and U+FF54, which Unicode lower-cases and
// width-folds to "t"). The canonical fold is A to Z only, so none of them
// equals the ASCII name and none of them holds what the ASCII name holds.
var lookalikeLetters = map[byte][]string{
	'k': {"\u212a"},
	's': {"\u017f", "\uff33", "\uff53"},
	'i': {"\u0130", "\uff29"},
	't': {"\uff34", "\uff54"},
}

// Lookalike returns name with one letter replaced by a look-alike, and
// whether it had a letter to replace.
func Lookalike(r *rand.Rand, name string) (string, bool) {
	var at []int
	for i := 0; i < len(name); i++ {
		if _, ok := lookalikeLetters[name[i]]; ok {
			at = append(at, i)
		}
	}
	if len(at) == 0 {
		return name, false
	}
	i := pick(r, at)
	return name[:i] + pick(r, lookalikeLetters[name[i]]) + name[i+1:], true
}

// GenCaseLookalike is GenCaseMixed with Unicode look-alikes among the names:
// a list "kitchen" with a Kelvin-sign "Kitchen" beside it, "senior" against
// "\u017fenior", and the same in the lists a reader holds and in the domain
// groups that grants name. A look-alike is a different name, so it never
// matches the name it resembles.
func GenCaseLookalike(seed uint64, i int) Case {
	c := GenCaseMixed(seed, i)
	r := rand.New(rand.NewPCG(seed^0x1d1d, uint64(i)))
	rename := func(n string) string { // one of the generator's lists is the kitchen
		if strings.EqualFold(n, "ops") {
			if n[0] == 'O' {
				return "Kitchen"
			}
			return "kitchen"
		}
		return n
	}
	for k := range c.Grants {
		if c.Grants[k].Kind == GkList {
			c.Grants[k].Ref = rename(c.Grants[k].Ref)
		}
	}
	for k := range c.Reader.Lists {
		c.Reader.Lists[k] = rename(c.Reader.Lists[k])
	}
	look := func(n string) string {
		if reservedWord(n) || !chance(r, 0.4) {
			return n
		}
		if l, ok := Lookalike(r, n); ok {
			return l
		}
		return n
	}
	for k := range c.Grants {
		switch c.Grants[k].Kind {
		case GkList, GkDomain:
			c.Grants[k].Ref = look(c.Grants[k].Ref)
		}
	}
	for k := range c.Reader.Lists {
		c.Reader.Lists[k] = look(c.Reader.Lists[k])
	}
	// Aimed: a grant that names a look-alike of a list the reader is on, and
	// a reader on a look-alike of a list a grant names.
	rd := c.Reader
	if len(rd.Lists) > 0 && (rd.Kind == RkStaff || rd.Kind == RkMember || rd.Kind == RkGuest) && chance(r, 0.4) {
		if l, ok := Lookalike(r, rd.Lists[0]); ok {
			c.Grants = append(c.Grants, Grant{App: c.Guard.App, Role: "user", Kind: GkList, Ref: l})
		}
	}
	for _, g := range c.Grants {
		if g.Kind == GkList && !reservedWord(g.Ref) && (rd.Kind == RkStaff || rd.Kind == RkMember || rd.Kind == RkGuest) && chance(r, 0.3) {
			if l, ok := Lookalike(r, g.Ref); ok {
				c.Reader.Lists = append(c.Reader.Lists, l)
			}
			break
		}
	}
	return c
}
