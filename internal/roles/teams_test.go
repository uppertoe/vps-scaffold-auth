package roles

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

const teamManifest = "ledger\tuser\tUser\tledger.example.com\n" +
	"ledger\tadmin\tAdministrator\tledger.example.com\n" +
	"ledger\temergency\tEmergency\tledger.example.com\n" +
	// Card lines before the @team line are skipped all the same.
	"@card-role\tledger\temergency\n" +
	"@path\tledger\t/admin/*\tadmin\n" +
	"@path\tledger\t*\tuser\n" +
	"@card-page\tledger\t/\tHome\n" +
	"@team\tledger\n" +
	"@team\tledger\n" +
	"@team\tnowhere\n" +
	"@team\tledger\textra\n" +
	"atlas\tuser\tUser\tatlas.example.com\n" +
	"@team\tatlas\n" +
	"caffeine\tuser\tUser\tcaffeine.example.com\n" +
	"caffeine\temergency\tEmergency\tcaffeine.example.com\n" +
	"@card-role\tcaffeine\temergency\n" +
	"@path\tcaffeine\t*\tuser\n" +
	"@card-page\tcaffeine\t/\tHome\n"

func teamFixture(t *testing.T) (Manifest, []string) {
	t.Helper()
	var logs []string
	m := ParseManifest(strings.NewReader(teamManifest), "example.com", func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	return m, logs
}

// A @team line opts its app in; a second one, one naming no app and a
// malformed one are logged and skipped; a @team app's card lines are
// skipped wherever they stand, and another app's are kept.
func TestTeamLine(t *testing.T) {
	m, logs := teamFixture(t)
	if !m.Apps["ledger"].Team || !m.Apps["atlas"].Team || m.Apps["caffeine"].Team {
		t.Fatalf("team: ledger %v, atlas %v, caffeine %v", m.Apps["ledger"].Team, m.Apps["atlas"].Team, m.Apps["caffeine"].Team)
	}
	if l := m.Apps["ledger"]; len(l.CardRoles) != 0 || len(l.CardPages) != 0 {
		t.Errorf("ledger kept card lines: %v %v", l.CardRoles, l.CardPages)
	}
	if c := m.Apps["caffeine"]; !c.CardRoles["emergency"] || len(c.CardPages) != 1 {
		t.Errorf("caffeine lost its card lines: %v %v", c.CardRoles, c.CardPages)
	}
	joined := strings.Join(logs, "\n")
	for _, want := range []string{"@team for ledger declared twice", `names app "nowhere"`, "@team wants 2 tab-separated fields", "where no card holds a role, so its card role is skipped", "so its card page is skipped"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no log line with %q in:\n%s", want, joined)
		}
	}
	if !m.Team("ledger") || m.Team("caffeine") || m.Team("nowhere") {
		t.Error("Manifest.Team is wrong")
	}
	if m.AppWide("ledger", "user") || !m.AppWide("caffeine", "user") || m.AppWide("caffeine", "emergency") {
		t.Error("Manifest.AppWide is wrong")
	}
}

// The deprecated @tenant line means the same as @team: the same manifest
// written with either gives each app the same App.Team, and @tenant alone
// logs a deprecation warning.
func TestTenantLineIsReadAsTeam(t *testing.T) {
	read := func(keyword string) (Manifest, string) {
		var logs []string
		text := "ledger\tuser\tUser\tledger.example.com\n" +
			"atlas\tuser\tUser\tatlas.example.com\n" +
			keyword + "\tledger\n"
		m := ParseManifest(strings.NewReader(text), "example.com", func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
		return m, strings.Join(logs, "\n")
	}
	withTeam, teamLogs := read("@team")
	withTenant, tenantLogs := read("@tenant")
	for _, app := range []string{"ledger", "atlas"} {
		if withTeam.Apps[app].Team != withTenant.Apps[app].Team {
			t.Errorf("%s: App.Team is %v with @team and %v with @tenant", app, withTeam.Apps[app].Team, withTenant.Apps[app].Team)
		}
	}
	if !withTenant.Apps["ledger"].Team || withTenant.Apps["atlas"].Team {
		t.Errorf("@tenant: ledger %v, atlas %v, want true, false", withTenant.Apps["ledger"].Team, withTenant.Apps["atlas"].Team)
	}
	if teamLogs != "" {
		t.Errorf("@team logged %q", teamLogs)
	}
	if !strings.Contains(tenantLogs, "@tenant is deprecated") {
		t.Errorf("@tenant logged %q, want a deprecation warning", tenantLogs)
	}
}

// No app-wide source gives a role in a @team app: a domain group, a list,
// a person, a network, guests or a card.
func TestAppWideSourcesGiveNothingInTeamApp(t *testing.T) {
	m, _ := teamFixture(t)
	env := Env{Networks: map[string][]netip.Prefix{"rdh": {netip.MustParsePrefix("10.0.0.0/8")}},
		Domains: map[string][]string{"staff": {"example.com"}}, Now: time.Now()}
	var as []store.RoleAssignment
	for _, app := range []string{"ledger", "caffeine"} {
		as = append(as,
			store.RoleAssignment{App: app, Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"},
			store.RoleAssignment{App: app, Role: "user", Kind: store.AssignList, Ref: "team"},
			store.RoleAssignment{App: app, Role: "user", Kind: store.AssignPerson, Ref: "amy@example.com"},
			store.RoleAssignment{App: app, Role: "user", Kind: store.AssignNetwork, Ref: "rdh"},
			store.RoleAssignment{App: app, Role: "user", Kind: store.AssignGuests},
		)
	}
	addr := netip.MustParseAddr("10.0.0.1")
	for name, sub := range map[string]Subject{
		"staff":   {Session: true, Email: "amy@example.com", Lists: map[string]bool{"team": true}, Addr: addr},
		"guest":   {Session: true, Guest: true, Email: "jo@partner.org", Addr: addr},
		"network": {Addr: addr},
		"card":    {Session: true, BreakGlass: true, CardApp: "ledger", CardRole: "user", Addr: addr},
	} {
		if got := Held(m.Apps["ledger"], sub, as, env); len(got) != 0 {
			t.Errorf("%s holds %v in a @team app", name, got)
		}
		if name != "card" {
			if got := Held(m.Apps["caffeine"], sub, as, env); len(got) == 0 {
				t.Errorf("%s holds nothing in an app-wide app", name)
			}
		}
	}
	if MaySignIn(m, "amy@example.com", map[string]bool{"team": true}, as[:5], env) {
		t.Error("an app-wide grant in a @team app is a reason to sign in")
	}
	if d, only := SignInDomains(m.Apps["ledger"], "user", as, env); d != nil || only {
		t.Errorf("SignInDomains for a @team app = %v, %v", d, only)
	}
}

func teamDataFixture(now time.Time) Teams {
	return Teams{
		Spaces: []store.Team{
			{App: "ledger", ID: "north"}, {App: "ledger", ID: "south"}, {App: "ledger", ID: "old", RetiredAt: now.Add(-time.Hour)},
			{App: "atlas", ID: "north"}, {App: "caffeine", ID: "north"},
		},
		Members: []store.TeamMember{
			{App: "ledger", Team: "north", Email: "amy@example.com"},
			{App: "ledger", Team: "south", Email: "amy@example.com"},
			{App: "ledger", Team: "old", Email: "amy@example.com"},
			{App: "ledger", Team: "south", Email: "bob@example.com", Until: now.Add(time.Minute)},
			{App: "ledger", Team: "north", Email: "cat@example.com", Until: now},
			{App: "caffeine", Team: "north", Email: "amy@example.com"},
			// A membership of a team with no row gives nothing.
			{App: "ledger", Team: "ghost", Email: "amy@example.com"},
		},
		Roles: []store.TeamRole{
			{App: "ledger", Team: "north", Email: "amy@example.com", Role: "user"},
			{App: "ledger", Team: "south", Email: "amy@example.com", Role: "admin"},
			{App: "ledger", Team: "south", Email: "amy@example.com", Role: "user"},
			{App: "ledger", Team: "old", Email: "amy@example.com", Role: "admin"},
			{App: "ledger", Team: "ghost", Email: "amy@example.com", Role: "admin"},
			// emergency is an ordinary role here: a @team app has no card role.
			{App: "ledger", Team: "north", Email: "amy@example.com", Role: "emergency"},
			{App: "ledger", Team: "north", Email: "amy@example.com", Role: "retired-role"},
			{App: "atlas", Team: "north", Email: "amy@example.com", Role: "user"},
			{App: "ledger", Team: "south", Email: "bob@example.com", Role: "user"},
			{App: "ledger", Team: "north", Email: "cat@example.com", Role: "user"},
		},
	}
}

// Membership is current only in a live team of the app, before its
// end; and a team's roles are its own alone.
func TestTeamHeldIsIsolated(t *testing.T) {
	m, _ := teamFixture(t)
	now := time.Now()
	w := teamDataFixture(now)
	ledger, atlas := m.Apps["ledger"], m.Apps["atlas"]
	if got := w.MemberOf(ledger, "Amy@Example.com", now); strings.Join(got, ",") != "north,south" {
		t.Errorf("amy is a member of %v in ledger, want north,south", got)
	}
	if got := w.MemberOf(atlas, "amy@example.com", now); len(got) != 0 {
		t.Errorf("amy is a member of %v in atlas, want none", got)
	}
	if got := w.MemberOf(m.Apps["caffeine"], "amy@example.com", now); len(got) != 0 {
		t.Errorf("a team row of an app without @team counts: %v", got)
	}
	if got := w.MemberOf(ledger, "bob@example.com", now); strings.Join(got, ",") != "south" {
		t.Errorf("bob before his end: %v", got)
	}
	if got := w.MemberOf(ledger, "bob@example.com", now.Add(time.Minute)); len(got) != 0 {
		t.Errorf("bob at his end: %v", got)
	}
	if got := w.MemberOf(ledger, "cat@example.com", now); len(got) != 0 {
		t.Errorf("cat at her end: %v", got)
	}
	for _, tc := range []struct{ team, want string }{
		{"north", "emergency,user"}, {"south", "admin,user"}, {"old", ""}, {"ghost", ""}, {"", ""}, {"nowhere", ""},
	} {
		if got := strings.Join(w.TeamHeld(ledger, "amy@example.com", tc.team, now), ","); got != tc.want {
			t.Errorf("amy in ledger/%s holds %q, want %q", tc.team, got, tc.want)
		}
	}
	if got := w.TeamHeld(atlas, "amy@example.com", "north", now); len(got) != 0 {
		t.Errorf("a role in atlas/north without membership: %v", got)
	}
	if got := w.TeamHeld(ledger, "bob@example.com", "north", now); len(got) != 0 {
		t.Errorf("bob holds %v in a team he is not a member of", got)
	}
	if !w.MaySignIn(m, "amy@example.com", now) || w.MaySignIn(m, "cat@example.com", now) || w.MaySignIn(m, "dan@example.com", now) {
		t.Error("Teams.MaySignIn is wrong")
	}
}
