package policy

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func teamManifest(t *testing.T) roles.Manifest {
	t.Helper()
	m := roles.ParseManifest(strings.NewReader(
		"ledger\tuser\tUser\tledger.example.com\n"+
			"ledger\tadmin\tAdministrator\tledger.example.com\n"+
			"@team\tledger\n"+
			"caffeine\tuser\tUser\tcaffeine.example.com\n"), "example.com", nil)
	if !m.Apps["ledger"].Team {
		t.Fatal("ledger is not a @team app")
	}
	return m
}

func teamInput(t *testing.T, kind Kind, email, role, chosen string) Input {
	now := time.Unix(1_800_000_000, 0)
	return Input{
		Now:      now,
		Manifest: teamManifest(t),
		Guard:    Guard{Named: true, App: "ledger", Role: role, Host: "ledger.example.com"},
		Reader:   Reader{Kind: kind, Email: email, Addr: netip.MustParseAddr("10.0.0.1"), Card: &CardState{App: "ledger", Role: "user", Active: true}},
		Grants: Grants{
			Networks: map[string][]netip.Prefix{"rdh": {netip.MustParsePrefix("10.0.0.0/8")}},
			Domains:  map[string][]string{"staff": {"example.com"}},
			Assignments: []store.RoleAssignment{
				{App: "ledger", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"},
				{App: "ledger", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"},
				{App: "ledger", Role: "admin", Kind: store.AssignPerson, Ref: "amy@example.com"},
				{App: "ledger", Role: "user", Kind: store.AssignGuests},
			},
		},
		Teams: roles.Teams{
			Spaces: []store.Team{{App: "ledger", ID: "north"}, {App: "ledger", ID: "south"}, {App: "ledger", ID: "east"}},
			Members: []store.TeamMember{
				{App: "ledger", Team: "north", Email: "amy@example.com"},
				{App: "ledger", Team: "south", Email: "amy@example.com"},
				{App: "ledger", Team: "east", Email: "bob@example.com"},
			},
			Roles: []store.TeamRole{
				{App: "ledger", Team: "north", Email: "amy@example.com", Role: "user"},
				{App: "ledger", Team: "south", Email: "amy@example.com", Role: "user"},
				{App: "ledger", Team: "south", Email: "amy@example.com", Role: "admin"},
				{App: "ledger", Team: "east", Email: "bob@example.com", Role: "user"},
			},
		},
		Chosen: chosen,
	}
}

// At a @team app a person is admitted within one team they are a
// member of, with that team's roles and team alone; several and no
// choice sends them to choose; a choice they do not hold is no choice; none
// is refused; a card, the deploy check and a network reader are never
// admitted, and app-wide grants give nothing.
func TestDecideInTeam(t *testing.T) {
	for _, tc := range []struct {
		name                string
		kind                Kind
		email, role, chosen string
		out                 Outcome
		team, roles, cause  string
	}{
		{"several, no choice", Staff, "amy@example.com", "", "", ChooseTeam, "", "", ReasonChooseTeam},
		{"north chosen", Staff, "amy@example.com", "", "north", Allow, "north", "user", ReasonRole},
		{"north chosen, at the admin role", Staff, "amy@example.com", "admin", "north", Denied, "", "", ReasonNoRole},
		{"south chosen, at the admin role", Member, "amy@example.com", "admin", "south", Allow, "south", "admin,user", ReasonRole},
		{"a forged choice of another's team", Staff, "amy@example.com", "", "east", ChooseTeam, "", "", ReasonChooseTeam},
		{"a choice of a team that does not exist", Staff, "amy@example.com", "", "west", ChooseTeam, "", "", ReasonChooseTeam},
		{"one membership, no choice", Guest, "bob@example.com", "", "", Allow, "east", "user", ReasonRole},
		{"one membership, a forged choice", Guest, "bob@example.com", "", "north", Allow, "east", "user", ReasonRole},
		{"no membership, app-wide grants", Staff, "cat@example.com", "", "", Denied, "", "", ReasonNoTeam},
		{"a card with a member's address", Card, "amy@example.com", "", "north", Denied, "", "", ReasonNoRole},
		{"the deploy check", Smoke, "amy@example.com", "", "north", Denied, "", "", ReasonSmoke},
		{"a network reader", NoSession, "", "", "", SignIn, "", "", ReasonSignIn},
	} {
		d := Decide(teamInput(t, tc.kind, tc.email, tc.role, tc.chosen))
		if d.Outcome != tc.out || d.Team != tc.team || strings.Join(d.Roles, ",") != tc.roles || d.Reason != tc.cause {
			t.Errorf("%s: %v team %q roles %v reason %q; want %v %q %q %q", tc.name, d.Outcome, d.Team, d.Roles, d.Reason, tc.out, tc.team, tc.roles, tc.cause)
		}
	}
}

// An app without @team never decides a team, however the team data
// reads.
func TestDecideOutsideTeamAppHasNoTeam(t *testing.T) {
	in := teamInput(t, Staff, "amy@example.com", "", "north")
	in.Guard = Guard{Named: true, App: "caffeine", Host: "caffeine.example.com"}
	in.Grants.Assignments = append(in.Grants.Assignments, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	in.Teams.Spaces = append(in.Teams.Spaces, store.Team{App: "caffeine", ID: "north"})
	in.Teams.Members = append(in.Teams.Members, store.TeamMember{App: "caffeine", Team: "north", Email: "amy@example.com"})
	d := Decide(in)
	if d.Outcome != Allow || d.Team != "" {
		t.Fatalf("caffeine: %v with team %q, want admitted with none", d.Outcome, d.Team)
	}
}
