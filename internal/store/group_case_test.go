package store

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// legacyMixedCase writes, as manual SQL could, a list "Senior" holding editor
// of lab, a member, an including list "Ward" and a list assignment by that
// name, none in the canonical case.
func legacyMixedCase(t *testing.T, s *SQLite) {
	t.Helper()
	now := time.Now().Unix()
	for _, q := range []string{
		`INSERT INTO groups (name, label, kind, created_at) VALUES ('Senior', '', 'list', ?)`,
		`INSERT INTO groups (name, label, kind, created_at) VALUES ('Ward', '', 'list', ?)`,
		`INSERT INTO group_members (group_name, email, created_at) VALUES ('Senior', 'gil@outside.example', ?)`,
		`INSERT INTO group_includes (group_name, included, created_at) VALUES ('Ward', 'Senior', ?)`,
		`INSERT INTO role_assignments (app, role, kind, ref, created_at) VALUES ('lab', 'editor', 'list', 'Senior', ?)`,
	} {
		if _, err := s.db.Exec(q, now); err != nil {
			t.Fatal(err)
		}
	}
}

// The store hands back every list and group name in the canonical form, so
// the role data and a session's groups name a list alike.
func TestStoreReadsGroupNamesCanonically(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	legacyMixedCase(t, s)

	as, err := s.ListRoleAssignments(ctx, "lab")
	if err != nil || len(as) != 1 || as[0].Ref != "senior" {
		t.Fatalf("assignments = %+v, %v; want one naming senior", as, err)
	}
	gs, err := s.GroupsForEmail(ctx, "gil@outside.example")
	if err != nil || !reflect.DeepEqual(gs, []string{"senior", "ward"}) {
		t.Errorf("GroupsForEmail = %v, %v; want [senior ward]", gs, err)
	}
	inc, err := s.ListGroupIncludes(ctx)
	if err != nil || !reflect.DeepEqual(inc, map[string][]string{"ward": {"senior"}}) {
		t.Errorf("ListGroupIncludes = %v, %v", inc, err)
	}
	groups, err := s.ListGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, g := range groups {
		names = append(names, g.Name)
	}
	if !reflect.DeepEqual(names, []string{"senior", "ward"}) {
		t.Errorf("ListGroups names = %v", names)
	}
	if own, err := s.GroupMembershipsOf(ctx, "gil@outside.example"); err != nil || !reflect.DeepEqual(own, []string{"senior"}) {
		t.Errorf("GroupMembershipsOf = %v, %v", own, err)
	}
	if m, ok, err := s.GroupMembersResolved(ctx, "ward"); err != nil || !ok || !reflect.DeepEqual(m, []string{"gil@outside.example"}) {
		t.Errorf("GroupMembersResolved(ward) = %v %v %v", m, ok, err)
	}
}

// A canonical name finds an older row stored in another case, so nothing
// written before is out of reach: a member is added to it and removed, its
// role is counted and taken away.
func TestStoreFindsAMixedCaseRowByItsCanonicalName(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	legacyMixedCase(t, s)

	if kind, ok, err := s.GroupKind(ctx, "senior"); err != nil || !ok || kind != GroupKindList {
		t.Fatalf("GroupKind(senior) = %q %v %v", kind, ok, err)
	}
	if _, err := s.AddGroupMembers(ctx, "senior", []string{"new@outside.example"}); err != nil {
		t.Fatal(err)
	}
	if m, err := s.ListGroupMembers(ctx, "senior"); err != nil || len(m) != 2 {
		t.Errorf("ListGroupMembers(senior) = %v, %v; want two", m, err)
	}
	if err := s.RemoveGroupMember(ctx, "senior", "new@outside.example"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.GroupRoleCount(ctx, "senior"); err != nil || n != 1 {
		t.Errorf("GroupRoleCount(senior) = %d, %v; want 1", n, err)
	}
	if err := s.ApplyRoleChanges(ctx, nil, []RoleAssignment{{App: "lab", Role: "editor", Kind: AssignList, Ref: "senior"}}, nil); err != nil {
		t.Fatal(err)
	}
	if as, _ := s.ListRoleAssignments(ctx, "lab"); len(as) != 0 {
		t.Errorf("the mixed-case assignment was not taken away: %+v", as)
	}
}

// A name given to the store is kept in the canonical form.
func TestStoreWritesGroupNamesCanonically(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if err := s.CreateGroupOfKind(ctx, "Senior", "", GroupKindList); err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyRoleChanges(ctx, []RoleAssignment{{App: "lab", Role: "editor", Kind: AssignList, Ref: " SENIOR"}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	var group, ref string
	if err := s.db.QueryRow(`SELECT name FROM groups`).Scan(&group); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT ref FROM role_assignments`).Scan(&ref); err != nil {
		t.Fatal(err)
	}
	if group != "senior" || ref != "senior" {
		t.Errorf("stored group %q and ref %q, want senior for both", group, ref)
	}
}
