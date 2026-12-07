package store

import (
	"context"
	"testing"
	"time"
)

func TestRoleUseKeepsTheLatest(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	t0 := time.Unix(1_800_000_000, 0)
	if err := s.RecordRoleUse(ctx, "P@Metro.example", "enquiries", t0); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordRoleUse(ctx, "p@metro.example", "enquiries", t0.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LastRoleUse(ctx, "p@metro.example", "enquiries"); err != nil || !got.Equal(t0) {
		t.Errorf("last use = %v, %v; want %v", got, err, t0)
	}
	if got, err := s.LastRoleUse(ctx, "p@metro.example", "caffeine"); err != nil || !got.IsZero() {
		t.Errorf("last use of another app = %v, %v; want none", got, err)
	}
	all, err := s.ListRoleUse(ctx)
	if err != nil || len(all) != 1 || !all[RoleUseKey{"p@metro.example", "enquiries"}].Equal(t0) {
		t.Errorf("all uses = %v, %v", all, err)
	}
}

func TestUnusedNoticeOncePerBasis(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	t0 := time.Unix(1_800_000_000, 0)
	n := UnusedNotice{App: "enquiries", Role: "user", Ref: "p@metro.example", Basis: t0, SentAt: t0.Add(time.Hour)}
	for i, want := range []bool{true, false} {
		if first, err := s.MarkUnusedNotice(ctx, n); err != nil || first != want {
			t.Errorf("mark %d = %v, %v; want %v", i, first, err, want)
		}
	}
	n.Basis = t0.Add(24 * time.Hour)
	if first, err := s.MarkUnusedNotice(ctx, n); err != nil || !first {
		t.Errorf("mark on a new basis = %v, %v; want true", first, err)
	}
	if got, err := s.ListUnusedNotices(ctx); err != nil || len(got) != 2 {
		t.Errorf("notices = %+v, %v; want 2", got, err)
	}
	for i, want := range []bool{true, false} {
		if first, err := s.MarkAccessSummary(ctx, "2026-W50", t0); err != nil || first != want {
			t.Errorf("summary mark %d = %v, %v; want %v", i, first, err, want)
		}
	}
	if err := s.PruneAccessReview(ctx, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListUnusedNotices(ctx); len(got) != 0 {
		t.Errorf("notices after pruning = %d", len(got))
	}
	if first, _ := s.MarkAccessSummary(ctx, "2026-W50", t0); !first {
		t.Error("the pruned week's summary is still recorded")
	}
}
