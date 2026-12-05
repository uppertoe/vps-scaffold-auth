package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestGroupKindsAndDomainRules(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	mustGroups(t, s, "advisers")
	if err := s.CreateGroupOfKind(ctx, "staff", "RDH and MDRI staff", GroupKindDomain); err != nil {
		t.Fatal(err)
	}
	groups, err := s.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, g := range groups {
		kinds[g.Name] = g.Kind
	}
	if kinds["advisers"] != GroupKindList || kinds["staff"] != GroupKindDomain {
		t.Fatalf("kinds = %v", kinds)
	}
	// The kind of an existing group cannot change.
	if err := s.CreateGroupOfKind(ctx, "advisers", "", GroupKindDomain); !errors.Is(err, ErrGroupKind) {
		t.Errorf("changing kind: err = %v, want ErrGroupKind", err)
	}
	for _, d := range []string{"@RDH.org.example", "mdri.edu.example", "rdh.org.example"} {
		if err := s.AddGroupDomain(ctx, "staff", d); err != nil {
			t.Fatalf("AddGroupDomain(%q): %v", d, err)
		}
	}
	cases := []struct {
		group, domain string
		want          error
	}{
		{"staff", "gmail.com", ErrWebmailDomain},
		{"staff", "@Outlook.com", ErrWebmailDomain},
		{"staff", "localhost", ErrInvalidDomain},
		{"staff", "a..b", ErrInvalidDomain},
		{"staff", "x y.org", ErrInvalidDomain},
		{"advisers", "rdh.org.example", ErrGroupKind},
		{"missing", "rdh.org.example", ErrNoSuchGroup},
	}
	for _, c := range cases {
		if err := s.AddGroupDomain(ctx, c.group, c.domain); !errors.Is(err, c.want) {
			t.Errorf("AddGroupDomain(%q, %q) = %v, want %v", c.group, c.domain, err, c.want)
		}
	}
	got, err := s.ListGroupDomains(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string][]string{"staff": {"mdri.edu.example", "rdh.org.example"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("domains = %v, want %v", got, want)
	}
	// A domain group has no members.
	if err := s.AddGroupMember(ctx, "staff", "a@rdh.org.example"); !errors.Is(err, ErrGroupKind) {
		t.Errorf("AddGroupMember on a domain group = %v, want ErrGroupKind", err)
	}
	if _, err := s.AddGroupMembers(ctx, "staff", []string{"a@rdh.org.example"}); !errors.Is(err, ErrGroupKind) {
		t.Errorf("AddGroupMembers on a domain group = %v, want ErrGroupKind", err)
	}
	if err := s.RemoveGroupDomain(ctx, "staff", "@MDRI.edu.example"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListGroupDomains(ctx); !reflect.DeepEqual(got["staff"], []string{"rdh.org.example"}) {
		t.Errorf("after remove: %v", got)
	}
	// Deleting the group removes its rules.
	if err := s.DeleteGroup(ctx, "staff"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListGroupDomains(ctx); len(got) != 0 {
		t.Errorf("rules outlived their group: %v", got)
	}
}

func TestRoleAssignments(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	mustGroups(t, s, "advisers")
	if err := s.CreateGroupOfKind(ctx, "staff", "", GroupKindDomain); err != nil {
		t.Fatal(err)
	}
	until := time.Unix(1_900_000_000, 0)
	ok := []RoleAssignment{
		{App: "caffeine", Role: "user", Kind: AssignDomainGroup, Ref: "staff"},
		{App: "caffeine", Role: "user", Kind: AssignNetwork, Ref: "rdh"},
		{App: "roster", Role: "user", Kind: AssignList, Ref: "advisers"},
		{App: "roster", Role: "admin", Kind: AssignPerson, Ref: "A.Citizen@RDH.org.example", How: AssignedByAdmin, CreatedBy: "boss@x"},
		{App: "enquiries", Role: "user", Kind: AssignGuests},
		{App: "enquiries", Role: "admin", Kind: AssignPerson, Ref: "p@gov.example", How: AssignedByInvite, Until: until},
	}
	for _, a := range ok {
		if err := s.AddRoleAssignment(ctx, a); err != nil {
			t.Fatalf("AddRoleAssignment(%+v): %v", a, err)
		}
	}
	bad := []struct {
		a    RoleAssignment
		want error
	}{
		{RoleAssignment{App: "x", Role: "user", Kind: AssignList, Ref: "staff"}, ErrGroupKind},
		{RoleAssignment{App: "x", Role: "user", Kind: AssignDomainGroup, Ref: "advisers"}, ErrGroupKind},
		{RoleAssignment{App: "x", Role: "user", Kind: AssignList, Ref: "missing"}, ErrNoSuchGroup},
		{RoleAssignment{App: "x", Role: "user", Kind: AssignPerson, Ref: "not-an-address", How: AssignedByAdmin}, ErrInvalidAssignment},
		{RoleAssignment{App: "x", Role: "user", Kind: AssignPerson, Ref: "a@x.org"}, ErrInvalidAssignment},
		{RoleAssignment{App: "x", Role: "user", Kind: AssignGuests, Ref: "someone"}, ErrInvalidAssignment},
		{RoleAssignment{App: "x", Role: "user", Kind: AssignNetwork}, ErrInvalidAssignment},
		{RoleAssignment{App: "x", Role: "user", Kind: AssignList, Ref: "advisers", Until: until}, ErrInvalidAssignment},
		{RoleAssignment{App: "", Role: "user", Kind: AssignGuests}, ErrInvalidAssignment},
		{RoleAssignment{App: "x", Role: "user", Kind: "everyone"}, ErrInvalidAssignment},
	}
	for _, b := range bad {
		if err := s.AddRoleAssignment(ctx, b.a); !errors.Is(err, b.want) {
			t.Errorf("AddRoleAssignment(%+v) = %v, want %v", b.a, err, b.want)
		}
	}
	all, err := s.ListRoleAssignments(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != len(ok) {
		t.Fatalf("got %d assignments, want %d", len(all), len(ok))
	}
	enq, err := s.ListRoleAssignments(ctx, "enquiries")
	if err != nil {
		t.Fatal(err)
	}
	if len(enq) != 2 || enq[0].Role != "admin" || !enq[0].Until.Equal(until) || enq[0].How != AssignedByInvite {
		t.Errorf("enquiries = %+v", enq)
	}
	roster, _ := s.ListRoleAssignments(ctx, "roster")
	if roster[0].Ref != "a.citizen@rdh.org.example" || roster[0].CreatedBy != "boss@x" {
		t.Errorf("person ref not lowered or created_by lost: %+v", roster[0])
	}
	// Adding again replaces until and how.
	if err := s.AddRoleAssignment(ctx, RoleAssignment{App: "enquiries", Role: "admin", Kind: AssignPerson, Ref: "p@gov.example", How: AssignedByAdmin}); err != nil {
		t.Fatal(err)
	}
	enq, _ = s.ListRoleAssignments(ctx, "enquiries")
	if !enq[0].Until.IsZero() || enq[0].How != AssignedByAdmin {
		t.Errorf("replace did not take: %+v", enq[0])
	}
	if err := s.RemoveRoleAssignment(ctx, "roster", "admin", AssignPerson, "A.CITIZEN@rdh.org.example"); err != nil {
		t.Fatal(err)
	}
	if roster, _ := s.ListRoleAssignments(ctx, "roster"); len(roster) != 1 {
		t.Errorf("after remove: %+v", roster)
	}
}

func TestBreakGlassRole(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	id, err := s.CreateBreakGlassCode(ctx, BreakGlassCode{Label: "Lab 1", TokenEnc: "e", TokenHash: "h"})
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := s.GetBreakGlassCode(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if c.App != "" || c.Role != "" {
		t.Errorf("a card with no app has app/role %q/%q", c.App, c.Role)
	}
	if err := s.SetBreakGlassRole(ctx, id, "notebook", "admin"); !errors.Is(err, ErrCardRole) {
		t.Errorf("admin role on a card = %v, want ErrCardRole", err)
	}
	if err := s.SetBreakGlassRole(ctx, id, "notebook", RoleUser); err != nil {
		t.Fatal(err)
	}
	c, _, _ = s.LookupBreakGlassByTokenHash(ctx, "h")
	if c.App != "notebook" || c.Role != RoleUser {
		t.Errorf("card = %+v", c)
	}
	id2, err := s.CreateBreakGlassCode(ctx, BreakGlassCode{Label: "Lab 2", App: "handbook", Role: RoleUser, TokenEnc: "e2", TokenHash: "h2"})
	if err != nil {
		t.Fatal(err)
	}
	if c, _, _ := s.GetBreakGlassCode(ctx, id2); c.App != "handbook" || c.Role != RoleUser {
		t.Errorf("created card = %+v", c)
	}
}

// A list or domain group stored under a reserved name (legacy data, manual
// SQL) cannot be given a role: a session's tier token would match it, not
// its members.
func TestAssignmentRefusesReservedGroupNames(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, name := range []string{"user", "admin", "guest"} {
		if err := s.CreateGroupOfKind(ctx, name, "", GroupKindList); err != nil {
			t.Fatalf("create %q: %v", name, err)
		}
		for _, kind := range []string{AssignList, AssignDomainGroup} {
			err := s.AddRoleAssignment(ctx, RoleAssignment{App: "enquiries", Role: "admin", Kind: kind, Ref: name})
			if !errors.Is(err, ErrInvalidAssignment) {
				t.Errorf("assign %s %q: err = %v, want ErrInvalidAssignment", kind, name, err)
			}
		}
	}
}

// A network or guests identify nobody, so, like a card, they may hold only
// an app's user role.
func TestNetworkAndGuestsHoldOnlyTheUserRole(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, a := range []RoleAssignment{
		{App: "enquiries", Role: "admin", Kind: AssignNetwork, Ref: "rdh"},
		{App: "enquiries", Role: "admin", Kind: AssignGuests},
	} {
		if err := s.AddRoleAssignment(ctx, a); !errors.Is(err, ErrInvalidAssignment) {
			t.Errorf("assign %s to admin: err = %v, want ErrInvalidAssignment", a.Kind, err)
		}
		if err := s.ApplyRoleChanges(ctx, []RoleAssignment{a}, nil, nil); err == nil {
			t.Errorf("ApplyRoleChanges gave %s the admin role", a.Kind)
		}
		a.Role = RoleUser
		if err := s.AddRoleAssignment(ctx, a); err != nil {
			t.Errorf("assign %s to user: %v", a.Kind, err)
		}
	}
}

// The webmail list refuses the big providers' regional variants and the
// Australian ISPs' mail, and not an institution's own domain.
func TestWebmailDomainsIncludeRegionalVariants(t *testing.T) {
	for _, d := range []string{
		"y7mail.com", "hotmail.co.uk", "yahoo.co.uk", "duck.com", "tutanota.com", "gmx.de",
		"internode.on.net", "outlook.co.nz", "Gmail.com", "live.com.au", "rocketmail.com",
		"mac.com", "web.de", "proton.me", "zohomail.com", "aol.com", "yandex.ru", "mail.ru",
		"fastmail.com", "bigpond.com", "optusnet.com.au", "iinet.net.au", "tpg.com.au", "dodo.com.au",
	} {
		if !IsWebmailDomain(d) {
			t.Errorf("%s is not refused", d)
		}
	}
	for _, d := range []string{"rdh.org.example", "mdri.edu.example", "metrohealth.example", "telstra.com"} {
		if IsWebmailDomain(d) {
			t.Errorf("%s is refused", d)
		}
	}
}
