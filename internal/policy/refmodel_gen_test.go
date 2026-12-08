package policy_test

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

var genNow = time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

func genWorld() Case {
	return Case{
		Now: genNow,
		Apps: []mApp{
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
	rd := mReader{}
	switch x := r.IntN(100); {
	case x < 12:
		rd.Kind = rkNone
	case x < 38:
		rd.Kind = rkStaff
	case x < 52:
		rd.Kind = rkMember
	case x < 68:
		rd.Kind = rkGuest
	case x < 90:
		rd.Kind = rkCard
	case x < 95:
		rd.Kind = rkUnknown
	default:
		rd.Kind = rkSmoke
	}
	rd.Email = pick(r, genPeople)
	if rd.Kind == rkCard {
		rd.Email = "Card " + string(rune('A'+r.IntN(4)))
		rd.HasCard = chance(r, 0.93)
		rd.CardApp = pick(r, []string{"lab", "lab", "lab", "other", "shop"})
		rd.CardRole = pick(r, []string{"user", "user", "emergency", "kiosk", "editor", "retired"})
		rd.CardActive = chance(r, 0.85)
	}
	if rd.Kind == rkStaff || rd.Kind == rkMember || rd.Kind == rkGuest {
		for _, l := range genLists {
			if chance(r, 0.4) {
				rd.Lists = append(rd.Lists, l)
			}
		}
		rd.Renewed = chance(r, 0.3)
	}
	if rd.Kind == rkStaff || rd.Kind == rkMember || rd.Kind == rkGuest || rd.Kind == rkUnknown || rd.Kind == rkSmoke {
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
		if rd.Kind != rkCard {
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
	g := mGuard{Named: true, App: app.Name, Host: pick(r, app.Hosts)}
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
		gr := mGrant{App: ga.Name, Kind: pick(r, []string{gkPerson, gkPerson, gkList, gkList, gkDomain, gkNetwork, gkGuests})}
		ordinary := []string{}
		for _, x := range ga.Roles {
			if !ga.isCardRole(x) {
				ordinary = append(ordinary, x)
			}
		}
		gr.Role = pick(r, ordinary)
		switch gr.Kind {
		case gkPerson:
			gr.Ref = strings.ToLower(rd.Email)
			if rd.Kind == rkCard || chance(r, 0.3) {
				gr.Ref = strings.ToLower(pick(r, genPeople))
			}
		case gkList:
			gr.Ref = pick(r, genLists)
			if len(rd.Lists) > 0 && chance(r, 0.7) {
				gr.Ref = pick(r, rd.Lists)
			}
			if chance(r, 0.08) { // legacy data: a list named like a tier token
				gr.Ref = pick(r, genMarkers)
			}
		case gkDomain:
			gr.Ref = pick(r, genDomains)
		case gkNetwork:
			gr.Ref = pick(r, genNets)
			gr.Role = "user"
		case gkGuests:
			gr.Role = "user"
		}
		c.Grants = append(c.Grants, gr)
	}

	// 3b. Aimed grants, so that the rarer rules are decisive often enough:
	// the network at a person guard, a network for a request with no
	// session, and a domain group at a guest's own domain.
	if g.Person && (rd.Kind == rkStaff || rd.Kind == rkMember || rd.Kind == rkGuest) && chance(r, 0.4) {
		c.Grants = append(c.Grants, mGrant{App: g.App, Role: "user", Kind: gkNetwork, Ref: "ward"})
		c.Reader.Addr = netip.MustParseAddr("10.1.2.3")
	}
	if rd.Kind == rkNone && chance(r, 0.4) {
		c.Grants = append(c.Grants, mGrant{App: g.App, Role: "user", Kind: gkNetwork, Ref: "ward"})
		c.Reader.Addr = netip.MustParseAddr(pick(r, []string{"10.1.2.3", "10.0.0.0", "::ffff:10.1.2.3"}))
	}
	if rd.Kind == rkGuest && chance(r, 0.3) {
		c.Grants = append(c.Grants, mGrant{App: g.App, Role: "user", Kind: gkDomain, Ref: pick(r, []string{"staffgroup", "partners"})})
		c.Reader.Email = pick(r, []string{"gil@staff.example", "pat@partner.example", "mo@outside.example", "lee@sub.staff.example"})
	}

	if (rd.Kind == rkStaff || rd.Kind == rkMember) && chance(r, 0.12) { // a subdomain of a role-holding domain
		c.Grants = append(c.Grants, mGrant{App: g.App, Role: pick(r, []string{"user", "editor"}), Kind: gkDomain, Ref: pick(r, []string{"staffgroup", "partners"})})
		c.Reader.Email = pick(r, []string{"lee@sub.staff.example", "ned@deep.sub.partner.example", "LEE@SUB.STAFF.EXAMPLE", "ivy@staff.example.au", "oz@xstaff.example"})
	}
	if (rd.Kind == rkStaff || rd.Kind == rkMember || rd.Kind == rkGuest) && chance(r, 0.08) { // a tier word that is also a list name (legacy data)
		w := pick(r, genMarkers)
		c.Grants = append(c.Grants, mGrant{App: g.App, Role: "user", Kind: gkList, Ref: w})
		c.Reader.Markers = append(c.Reader.Markers, w)
	}

	// 4. Perturbations: expiry (at, just before and just after the end),
	// grants of retired and card roles, a list that becomes staff only,
	// a network or guests grant given a role it may not hold.
	for k := range c.Grants {
		gr := &c.Grants[k]
		if gr.Kind == gkPerson && chance(r, 0.45) {
			gr.Until = genNow.Add(pick(r, []time.Duration{-24 * time.Hour, -time.Hour, -time.Nanosecond, 0, time.Nanosecond, time.Minute, 24 * time.Hour, 24 * 365 * time.Hour}))
		}
		if chance(r, 0.04) {
			gr.Role = "retired"
		}
		if chance(r, 0.05) {
			if a := c.app(gr.App); a != nil && len(a.CardRoles) > 0 {
				gr.Role = pick(r, a.CardRoles)
			}
		}
		if (gr.Kind == gkNetwork || gr.Kind == gkGuests) && chance(r, 0.06) {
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
