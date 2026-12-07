package store

import (
	"context"
	"slices"
	"testing"
	"time"
)

// guestData gives addr two passkeys, a live code and three lists, and
// another address a passkey and the same lists.
func guestData(t *testing.T, s *SQLite, addr string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	for i, who := range []string{addr, addr, "other@example.org"} {
		if _, err := s.CreatePasskey(ctx, Passkey{Email: who, CredentialID: []byte{byte('a' + i)}, Alg: -7, PublicKey: []byte("k"), UserHandle: []byte{byte('h' + i)}, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SaveCode(ctx, addr, "hash", now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{"alpha", "fed", "zulu"} {
		if err := s.CreateGroup(ctx, g, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddGroupMembers(ctx, g, []string{addr, "other@example.org"}); err != nil {
			t.Fatal(err)
		}
	}
}

func heldBy(t *testing.T, s *SQLite, addr string) (passkeys int, code bool, groups []string) {
	t.Helper()
	ctx := context.Background()
	pks, err := s.ListPasskeys(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	if code, err = s.HasRecentCode(ctx, addr, time.Now()); err != nil {
		t.Fatal(err)
	}
	if groups, err = s.GroupMembershipsOf(ctx, addr); err != nil {
		t.Fatal(err)
	}
	return len(pks), code, groups
}

// DeleteGuestAccount removes the passkeys, the code and the groups keep does
// not keep, and nothing of another address's; the wrong-code counters stay.
func TestDeleteGuestAccount(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	const addr = "guest@example.org"
	guestData(t, s, addr)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO code_wrong_days (email, day, wrong) VALUES (?, '2026-12-06', 3)`, addr); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO code_attempts (email, client_ip, attempts) VALUES (?, '192.0.2.1', 2)`, addr); err != nil {
		t.Fatal(err)
	}
	got, err := s.DeleteGuestAccount(ctx, addr, func(g string) bool { return g == "fed" })
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Passkeys) != 2 || string(got.Passkeys[0]) != "a" || string(got.Passkeys[1]) != "b" || !slices.Equal(got.Lists, []string{"alpha", "zulu"}) {
		t.Errorf("removed %q and %v", got.Passkeys, got.Lists)
	}
	if pks, code, groups := heldBy(t, s, addr); pks != 0 || code || !slices.Equal(groups, []string{"fed"}) {
		t.Errorf("left %d passkeys, code %v, groups %v", pks, code, groups)
	}
	if pks, _, groups := heldBy(t, s, "other@example.org"); pks != 1 || len(groups) != 3 {
		t.Errorf("the other address was changed: %d passkeys, %v", pks, groups)
	}
	var wrong, attempts int
	if err := s.db.QueryRowContext(ctx, `SELECT wrong FROM code_wrong_days WHERE email = ?`, addr).Scan(&wrong); err != nil || wrong != 3 {
		t.Errorf("the daily wrong-code counter is %d (%v), want 3", wrong, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT attempts FROM code_attempts WHERE email = ?`, addr).Scan(&attempts); err != nil || attempts != 2 {
		t.Errorf("the per-network attempt counter is %d (%v), want 2", attempts, err)
	}
}

// A failure part-way removes nothing: the passkeys and the code deleted
// before the failing statement come back.
func TestDeleteGuestAccountIsAllOrNothing(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	const addr = "guest@example.org"
	guestData(t, s, addr)
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER refuse_zulu BEFORE DELETE ON group_members WHEN old.group_name = 'zulu'
		BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteGuestAccount(ctx, addr, nil); err == nil {
		t.Fatal("the deletion did not fail")
	}
	if pks, code, groups := heldBy(t, s, addr); pks != 2 || !code || len(groups) != 3 {
		t.Errorf("a failed deletion left %d passkeys, code %v, groups %v; want all of them", pks, code, groups)
	}
}
