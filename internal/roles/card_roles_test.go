package roles

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// cardApp is an app with an ordinary admin role and two card roles.
func cardApp(t *testing.T) (*App, []string) {
	t.Helper()
	m, logs := parseLogged(t,
		"ward\tuser\tUser\tward.{$DOMAIN}",
		"ward\tadmin\tAdministrator\tward.{$DOMAIN}",
		"ward\temergency\tEmergency\tward.{$DOMAIN}",
		"ward\tdrills\tDrills\tward.{$DOMAIN}",
		"@card-role\tward\temergency",
		"@card-role\tward\tdrills",
		"@path\tward\t/admin/*\tadmin",
		"@path\tward\t/emergency/*\temergency",
		"@path\tward\t/drills/*\tdrills",
		"@path\tward\t*\tuser",
		"@card-page\tward\t/emergency/start\tEmergency start",
		"@card-page\tward\t/home\tHome",
	)
	return m.Apps["ward"], logs
}

func TestManifestCardRoles(t *testing.T) {
	a, logs := cardApp(t)
	if len(logs) != 0 {
		t.Fatalf("logs: %q", logs)
	}
	if !a.CardRole("emergency") || !a.CardRole("drills") || a.CardRole("user") || a.CardRole("admin") || a.CardRole("nope") {
		t.Errorf("card roles = %v", a.CardRoles)
	}
	if want := []CardPage{{"/emergency/start", "Emergency start"}, {"/home", "Home"}}; !reflect.DeepEqual(a.CardPages, want) {
		t.Errorf("card pages = %+v", a.CardPages)
	}
	var nilApp *App
	if nilApp.CardRole("emergency") {
		t.Error("a nil app has a card role")
	}

	m, logs := parseLogged(t,
		"@card-role\tw\temergency", // before the role lines that declare it: accepted
		"w\tuser\tUser\tw.{$DOMAIN}",
		"w\tadmin\tAdministrator\tw.{$DOMAIN}",
		"w\temergency\tEmergency\tw.{$DOMAIN}",
		"@card-role\tw\tuser",      // the user role: refused
		"@card-role\tw\tghost",     // undeclared: refused
		"@card-role\tw\temergency", // twice: refused
		"@card-role\tnope\tx",      // undeclared app: refused
		"@card-role\tw",            // too few fields: refused
		"@card-role\tw\tadmin\tx",  // too many fields: refused
		"@path\tw\t/admin/*\tadmin",
		"@path\tw\t/e/*\temergency",
		"@card-page\tw\t/admin/x\tAdmin",  // under an ordinary role: refused
		"@card-page\tw\t/e/go\tEmergency", // under a card role: accepted
	)
	w := m.Apps["w"]
	if !w.CardRole("emergency") || w.CardRole("user") || w.CardRole("admin") || len(w.CardRoles) != 1 {
		t.Errorf("card roles = %v", w.CardRoles)
	}
	if len(w.CardPages) != 1 || w.CardPages[0].Path != "/e/go" {
		t.Errorf("card pages = %+v", w.CardPages)
	}
	if len(logs) != 7 {
		t.Errorf("logged %d problems, want 7:\n%s", len(logs), strings.Join(logs, "\n"))
	}
	for _, want := range []string{`other than "user"; "user" is not`, `"ghost" is not`, "declared twice", "card page \"/admin/x\""} {
		if !strings.Contains(strings.Join(logs, "\n"), want) {
			t.Errorf("no log mentions %q:\n%s", want, strings.Join(logs, "\n"))
		}
	}
	if !m.Ordinary("w", "admin") || !m.Ordinary("w", "user") || m.Ordinary("w", "emergency") || m.Ordinary("w", "ghost") {
		t.Error("Ordinary wrong")
	}
	if m.Grants(store.RoleAssignment{App: "w", Role: "emergency", Kind: store.AssignPerson, Ref: "a@b.c"}) {
		t.Error("an assignment of a card role grants")
	}
	if !m.Grants(store.RoleAssignment{App: "w", Role: "admin", Kind: store.AssignPerson, Ref: "a@b.c"}) {
		t.Error("an assignment of an ordinary role does not grant")
	}
}

// The admission ladder, case by case: every combination of a held role and
// a guarding role in an app with ordinary and card roles.
func TestAdmitsLadder(t *testing.T) {
	a, _ := cardApp(t)
	cases := []struct {
		held []string
		role string
		want bool
	}{
		// A role admits its own holders.
		{[]string{"user"}, "user", true},
		{[]string{"admin"}, "admin", true},
		{[]string{"emergency"}, "emergency", true},
		{[]string{"drills"}, "drills", true},
		// The user role admits any ordinary role, but no card role.
		{[]string{"admin"}, "user", true},
		{[]string{"emergency"}, "user", false},
		{[]string{"drills", "emergency"}, "user", false},
		// A card role admits any ordinary role.
		{[]string{"user"}, "emergency", true},
		{[]string{"admin"}, "emergency", true},
		// A card role does not admit another card role.
		{[]string{"drills"}, "emergency", false},
		// Any other ordinary role admits only itself.
		{[]string{"user"}, "admin", false},
		{[]string{"emergency"}, "admin", false},
		{[]string{"drills", "emergency"}, "admin", false},
		// Nothing held admits nothing.
		{nil, "user", false},
		{nil, "emergency", false},
		{nil, "admin", false},
		// A role the app does not declare is ordinary in the ladder, but
		// /verify passes only declared roles (declaredOnly).
		{[]string{"ghost"}, "admin", false},
	}
	for _, c := range cases {
		if got := Admits(a, c.held, c.role); got != c.want {
			t.Errorf("Admits(%v, %q) = %v, want %v", c.held, c.role, got, c.want)
		}
	}
}

func TestHeldCardRoles(t *testing.T) {
	a, _ := cardApp(t)
	env := Env{Networks: map[string][]netip.Prefix{"rch": {netip.MustParsePrefix("10.40.0.0/16")}},
		Domains: map[string][]string{"staff": {"rch.org.au"}}, Now: time.Unix(1_800_000_000, 0)}
	// Leftover assignments of a card role, from before it became one.
	as := []store.RoleAssignment{
		{App: "ward", Role: "emergency", Kind: store.AssignPerson, Ref: "p@rch.org.au"},
		{App: "ward", Role: "emergency", Kind: store.AssignList, Ref: "exec"},
		{App: "ward", Role: "emergency", Kind: store.AssignDomainGroup, Ref: "staff"},
		{App: "ward", Role: "emergency", Kind: store.AssignNetwork, Ref: "rch"},
		{App: "ward", Role: "emergency", Kind: store.AssignGuests},
		{App: "ward", Role: "user", Kind: store.AssignNetwork, Ref: "rch"},
	}
	outside := netip.MustParseAddr("203.0.113.4")
	card := func(app, role string) Subject {
		return Subject{Session: true, BreakGlass: true, Email: "breakglass:Bed 7", CardApp: app, CardRole: role, Addr: outside}
	}
	cases := []struct {
		name string
		s    Subject
		want []string
	}{
		{"card holding a card role", card("ward", "emergency"), []string{"emergency"}},
		{"card holding the user role", card("ward", "user"), []string{"user"}},
		{"card holding an ordinary role holds nothing", card("ward", "admin"), []string{}},
		{"card holding an undeclared role holds nothing", card("ward", "ghost"), []string{}},
		{"card for another app", card("other", "emergency"), []string{}},
		{"a person given a card role holds nothing", Subject{Session: true, Email: "p@rch.org.au", Lists: map[string]bool{"exec": true}, Addr: outside}, []string{}},
		{"a guest holds no card role", Subject{Session: true, Guest: true, Email: "x@gmail.com", Addr: outside}, []string{}},
		{"a network holds only user", Subject{Addr: netip.MustParseAddr("10.40.1.1")}, []string{"user"}},
	}
	for _, c := range cases {
		if got := Held(a, c.s, as, env); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: Held = %v, want %v", c.name, got, c.want)
		}
	}
	if got := Held(nil, card("ward", "user"), as, env); len(got) != 0 {
		t.Errorf("a nil app holds %v", got)
	}

	// A network visitor and a named user reach a card-role path; a card
	// holding a card role does not reach a user path.
	if !Admits(a, Held(a, Subject{Addr: netip.MustParseAddr("10.40.1.1")}, as, env), "emergency") {
		t.Error("a network visitor is refused on a card-role path")
	}
	if Admits(a, Held(a, card("ward", "emergency"), as, env), "user") {
		t.Error("a card-role card reaches a user path")
	}
}

func TestSignInCardRoles(t *testing.T) {
	a, _ := cardApp(t)
	m := Manifest{Apps: map[string]*App{"ward": a}}
	env := Env{Domains: map[string][]string{"staff": {"rch.org.au"}, "other": {"mcri.edu.au"}}, Now: time.Unix(1_800_000_000, 0)}
	as := []store.RoleAssignment{
		{App: "ward", Role: "emergency", Kind: store.AssignPerson, Ref: "p@nsw.gov.au"},
		{App: "ward", Role: "emergency", Kind: store.AssignList, Ref: "exec"},
		{App: "ward", Role: "emergency", Kind: store.AssignDomainGroup, Ref: "other"},
		{App: "ward", Role: "admin", Kind: store.AssignDomainGroup, Ref: "staff"},
	}
	if MaySignIn(m, "p@nsw.gov.au", nil, as, env) || MaySignIn(m, "x@gmail.com", map[string]bool{"exec": true}, as, env) || MaySignIn(m, "a@mcri.edu.au", nil, as, env) {
		t.Error("an assignment of a card role lets an address sign in")
	}
	if !MaySignIn(m, "a@rch.org.au", nil, as, env) {
		t.Error("an ordinary role does not let an address sign in")
	}
	for _, role := range []string{"user", "emergency"} {
		ds, only := SignInDomains(a, role, as, env)
		if !reflect.DeepEqual(ds, []string{"rch.org.au"}) || !only {
			t.Errorf("SignInDomains(%s) = %v, %v; want rch.org.au alone", role, ds, only)
		}
	}
	if ds, _ := SignInDomains(nil, "user", as, env); ds != nil {
		t.Errorf("a nil app hints %v", ds)
	}
}

// FuzzParseManifest feeds the parser arbitrary manifests, with a corpus of
// role, keyword and @card-role lines. Whatever it reads, every app it keeps
// declares the user role, never holds the user role or an undeclared role as
// a card role, and offers only card pages that a card can reach.
func FuzzParseManifest(f *testing.F) {
	for _, seed := range []string{
		"a\tuser\tUser\ta.{$DOMAIN}\n@path\ta\t*\tuser",
		"a\tuser\tUser\ta.{$DOMAIN}\na\temergency\tEmergency\ta.{$DOMAIN}\n@card-role\ta\temergency\n@path\ta\t/e/*\temergency\n@path\ta\t*\tuser\n@card-page\ta\t/e/go\tGo",
		"a\tuser\tUser\ta.{$DOMAIN}\n@card-role\ta\tuser",
		"a\tuser\tUser\ta.{$DOMAIN}\n@card-role\ta\tghost",
		"a\tuser\tUser\ta.{$DOMAIN}\na\tadmin\tAdmin\ta\n@card-role\ta\tadmin\n@card-role\ta\tadmin\n@path\ta\t/x\tadmin\n@card-page\ta\t/x\tX",
		"@card-role\ta\temergency\na\temergency\tE\th\na\tuser\tU\th",
		"@card-role\t\t\n@card-role\ta\n@card-role\ta\tb\tc",
		"a\tuser\tUser\th\n@open\ta\t/\tWhy\n@card-page\ta\t/\tHome",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		m := ParseManifest(strings.NewReader(in), "example.org", nil)
		for name, a := range m.Apps {
			if _, ok := a.Roles[UserRole]; !ok {
				t.Fatalf("%s has no user role", name)
			}
			if a.CardRole(UserRole) {
				t.Fatalf("%s holds the user role as a card role", name)
			}
			for r := range a.CardRoles {
				if _, ok := a.Roles[r]; !ok {
					t.Fatalf("%s card role %q is undeclared", name, r)
				}
				// A card role never satisfies the user role.
				if Admits(a, []string{r}, UserRole) {
					t.Fatalf("%s card role %q admits the user role", name, r)
				}
			}
			for _, p := range a.CardPages {
				d, ok := a.Decide(p.Path)
				if !ok || d.Open() || (d.Role != UserRole && !a.CardRole(d.Role)) {
					t.Fatalf("%s card page %q is decided by %+v", name, p.Path, d)
				}
			}
		}
	})
}
