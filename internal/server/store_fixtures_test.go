package server

import (
	"context"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The fixtures below set up and read records for tests through the same
// store methods production uses. The store has no write path that only
// tests call, so production has one way to write each kind of record.

// addGroupMember adds one address to a list.
func addGroupMember(ctx context.Context, st store.Store, group, email string) error {
	_, err := st.AddGroupMembers(ctx, group, []string{email})
	return err
}

// addRoleAssignment gives one role, checked as the admin pages' changes are.
func addRoleAssignment(ctx context.Context, st store.Store, a store.RoleAssignment) error {
	return st.ApplyRoleChanges(ctx, []store.RoleAssignment{a}, nil, nil)
}

// removeRoleAssignment takes one role away.
func removeRoleAssignment(ctx context.Context, st store.Store, app, role, kind, ref string) error {
	return st.ApplyRoleChanges(ctx, nil, []store.RoleAssignment{{App: app, Role: role, Kind: kind, Ref: ref}}, nil)
}

// listAuthEvents returns the sign-in events of one address, or of every
// address when email is empty, newest first.
func listAuthEvents(ctx context.Context, st store.Store, email string, limit int) ([]store.AuthEvent, error) {
	return st.ListAuthEventsFiltered(ctx, store.AccessFilter{Email: email, EmailExact: true}, limit)
}

// listAppAccess returns one entry for each hourly app-access row of one
// address, or of every address when email is empty, from the access log's
// own summary (whose Hours counts the rows).
func listAppAccess(ctx context.Context, st store.Store, email string, limit int) ([]store.AppAccess, error) {
	sums, err := st.SummariseAppAccess(ctx, store.AccessFilter{Email: email, EmailExact: true}, 0)
	if err != nil {
		return nil, err
	}
	var out []store.AppAccess
	for _, s := range sums {
		for range s.Hours {
			if len(out) == limit {
				return out, nil
			}
			out = append(out, store.AppAccess{Email: s.Email, Host: s.Host, Kind: s.Kind})
		}
	}
	return out, nil
}

// setTOTPSecret stores an administrator's sealed authenticator secret, as
// the -totp-enroll command does. The server's Store has no such method: its
// one way to save a secret is the confirmed setup.
func setTOTPSecret(t *testing.T, st store.Store, email, sealed string) {
	t.Helper()
	sq, ok := st.(*store.SQLite)
	if !ok {
		t.Fatalf("setTOTPSecret needs the SQLite store, got %T", st)
	}
	if err := sq.SetTOTPSecret(context.Background(), email, sealed); err != nil {
		t.Fatal(err)
	}
}

// approveReaders approves every existing group each of srv's member readers
// lists, as an administrator does on the App feeds page. A group that does
// not exist cannot be approved and is left out.
func approveReaders(t *testing.T, srv *Server) {
	t.Helper()
	for _, r := range srv.members.readers {
		for _, g := range r.groups {
			if _, err := srv.store.ApproveMemberReader(context.Background(), r.app, g, "admin@example.com", srv.now()); err != nil {
				t.Fatal(err)
			}
		}
	}
}
