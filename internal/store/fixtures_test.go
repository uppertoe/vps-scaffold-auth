package store

import "context"

// The fixtures below set up records for tests through the same methods
// production uses, so the store has no write path that only tests call.

// addGroupMember adds one address to a list.
func addGroupMember(ctx context.Context, st Store, group, email string) error {
	_, err := st.AddGroupMembers(ctx, group, []string{email})
	return err
}

// addRoleAssignment gives one role, checked as ApplyRoleChanges checks it.
func addRoleAssignment(ctx context.Context, st Store, a RoleAssignment) error {
	return st.ApplyRoleChanges(ctx, []RoleAssignment{a}, nil, nil)
}

// removeRoleAssignment takes one role away.
func removeRoleAssignment(ctx context.Context, st Store, app, role, kind, ref string) error {
	return st.ApplyRoleChanges(ctx, nil, []RoleAssignment{{App: app, Role: role, Kind: kind, Ref: ref}}, nil)
}
