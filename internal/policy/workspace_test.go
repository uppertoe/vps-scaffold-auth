package policy

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func wsManifest(t *testing.T) roles.Manifest {
	t.Helper()
	m := roles.ParseManifest(strings.NewReader(
		"ledger\tuser\tUser\tledger.example.com\n"+
			"ledger\tadmin\tAdministrator\tledger.example.com\n"+
			"@tenant\tledger\n"+
			"caffeine\tuser\tUser\tcaffeine.example.com\n"), "example.com", nil)
	if !m.Apps["ledger"].Tenant {
		t.Fatal("ledger is not a @tenant app")
	}
	return m
}

func wsInput(t *testing.T, kind Kind, email, role, chosen string) Input {
	now := time.Unix(1_800_000_000, 0)
	return Input{
		Now:      now,
		Manifest: wsManifest(t),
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
		Workspaces: roles.Workspaces{
			Spaces: []store.Workspace{{App: "ledger", ID: "north"}, {App: "ledger", ID: "south"}, {App: "ledger", ID: "east"}},
			Members: []store.WorkspaceMember{
				{App: "ledger", Workspace: "north", Email: "amy@example.com"},
				{App: "ledger", Workspace: "south", Email: "amy@example.com"},
				{App: "ledger", Workspace: "east", Email: "bob@example.com"},
			},
			Roles: []store.WorkspaceRole{
				{App: "ledger", Workspace: "north", Email: "amy@example.com", Role: "user"},
				{App: "ledger", Workspace: "south", Email: "amy@example.com", Role: "user"},
				{App: "ledger", Workspace: "south", Email: "amy@example.com", Role: "admin"},
				{App: "ledger", Workspace: "east", Email: "bob@example.com", Role: "user"},
			},
		},
		Chosen: chosen,
	}
}

// At a @tenant app a person is admitted within one workspace they are a
// member of, with that workspace's roles and tenant alone; several and no
// choice sends them to choose; a choice they do not hold is no choice; none
// is refused; a card, the deploy check and a network reader are never
// admitted, and app-wide grants give nothing.
func TestDecideInWorkspace(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		kind                 Kind
		email, role, chosen  string
		out                  Outcome
		tenant, roles, cause string
	}{
		{"several, no choice", Staff, "amy@example.com", "", "", ChooseWorkspace, "", "", ReasonChooseWorkspace},
		{"north chosen", Staff, "amy@example.com", "", "north", Allow, "north", "user", ReasonRole},
		{"north chosen, at the admin role", Staff, "amy@example.com", "admin", "north", Denied, "", "", ReasonNoRole},
		{"south chosen, at the admin role", Member, "amy@example.com", "admin", "south", Allow, "south", "admin,user", ReasonRole},
		{"a forged choice of another's workspace", Staff, "amy@example.com", "", "east", ChooseWorkspace, "", "", ReasonChooseWorkspace},
		{"a choice of a workspace that does not exist", Staff, "amy@example.com", "", "west", ChooseWorkspace, "", "", ReasonChooseWorkspace},
		{"one membership, no choice", Guest, "bob@example.com", "", "", Allow, "east", "user", ReasonRole},
		{"one membership, a forged choice", Guest, "bob@example.com", "", "north", Allow, "east", "user", ReasonRole},
		{"no membership, app-wide grants", Staff, "cat@example.com", "", "", Denied, "", "", ReasonNoWorkspace},
		{"a card with a member's address", Card, "amy@example.com", "", "north", Denied, "", "", ReasonNoRole},
		{"the deploy check", Smoke, "amy@example.com", "", "north", Denied, "", "", ReasonSmoke},
		{"a network reader", NoSession, "", "", "", SignIn, "", "", ReasonSignIn},
	} {
		d := Decide(wsInput(t, tc.kind, tc.email, tc.role, tc.chosen))
		if d.Outcome != tc.out || d.Tenant != tc.tenant || strings.Join(d.Roles, ",") != tc.roles || d.Reason != tc.cause {
			t.Errorf("%s: %v tenant %q roles %v reason %q; want %v %q %q %q", tc.name, d.Outcome, d.Tenant, d.Roles, d.Reason, tc.out, tc.tenant, tc.roles, tc.cause)
		}
	}
}

// An app without @tenant never decides a tenant, however the workspace data
// reads.
func TestDecideOutsideTenantAppHasNoTenant(t *testing.T) {
	in := wsInput(t, Staff, "amy@example.com", "", "north")
	in.Guard = Guard{Named: true, App: "caffeine", Host: "caffeine.example.com"}
	in.Grants.Assignments = append(in.Grants.Assignments, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	in.Workspaces.Spaces = append(in.Workspaces.Spaces, store.Workspace{App: "caffeine", ID: "north"})
	in.Workspaces.Members = append(in.Workspaces.Members, store.WorkspaceMember{App: "caffeine", Workspace: "north", Email: "amy@example.com"})
	d := Decide(in)
	if d.Outcome != Allow || d.Tenant != "" {
		t.Fatalf("caffeine: %v with tenant %q, want admitted with none", d.Outcome, d.Tenant)
	}
}
