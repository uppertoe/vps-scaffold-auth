package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A new database has one design, Department standard, at A6.
func TestFreshDatabaseHasTheStandardDesign(t *testing.T) {
	s := newTestStore(t)
	ds, err := s.ListCardDesigns(context.Background())
	if err != nil || len(ds) != 1 {
		t.Fatalf("designs %v, %v", ds, err)
	}
	d := ds[0]
	if d.Name != StandardDesignName || d.Size != "A6" || d.Header != "#003a5c" || !d.Stripe || d.LogoSource != DesignLogoSite || d.LogoMode != DesignLogoWhite || d.Steps != DefaultDesignSteps {
		t.Errorf("standard design %+v", d)
	}
}

func TestDesignInUseAndLastDesign(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	ds, _ := s.ListCardDesigns(ctx)
	std := ds[0]
	if err := s.DeleteCardDesign(ctx, std.ID); !errors.Is(err, ErrLastDesign) {
		t.Fatalf("deleting the only design: %v", err)
	}
	d := std
	d.Name = "Workshops, light"
	id, err := s.CreateCardDesign(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateCardDesign(ctx, d); !errors.Is(err, ErrDesignName) {
		t.Fatalf("a second design of the same name: %v", err)
	}
	card, _ := s.CreateBreakGlassCode(ctx, BreakGlassCode{Label: "Workshop 6", App: "handbook", Role: RoleUser, TokenEnc: "e", TokenHash: "h", DesignID: id})
	if err := s.DeleteCardDesign(ctx, id); !errors.Is(err, ErrDesignInUse) {
		t.Fatalf("deleting a design in use: %v", err)
	}
	if err := s.RevokeBreakGlassCode(ctx, card); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCardDesign(ctx, id); err != nil {
		t.Fatalf("deleting a design only a withdrawn card used: %v", err)
	}
	c, _, _ := s.GetBreakGlassCode(ctx, card)
	if c.DesignID != 0 {
		t.Errorf("the withdrawn card still names design %d", c.DesignID)
	}
}

// Replacing a card keeps its old code's hash, and the new card starts with
// no download and no test.
func TestReplaceRetiresTheOldCode(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	id, _ := s.CreateBreakGlassCode(ctx, BreakGlassCode{Label: "Workshop 6", TokenEnc: "e", TokenHash: "old"})
	now := time.Unix(1_800_000_000, 0)
	s.MarkCardPDF(ctx, id, now)
	s.MarkCardTested(ctx, id, now)
	if c, _, _ := s.GetBreakGlassCode(ctx, id); !c.PDFAt.Equal(now) || !c.TestedAt.Equal(now) {
		t.Fatalf("marks not kept: %+v", c)
	}
	if err := s.RemintBreakGlassCode(ctx, id, "e2", "new"); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := s.LookupRetiredToken(ctx, "old"); err != nil || !ok || got != id {
		t.Fatalf("retired lookup %d %v %v", got, ok, err)
	}
	if _, ok, _ := s.LookupRetiredToken(ctx, "new"); ok {
		t.Error("the live code is listed as retired")
	}
	if c, _, _ := s.GetBreakGlassCode(ctx, id); !c.PDFAt.IsZero() || !c.TestedAt.IsZero() {
		t.Errorf("the replaced card kept its marks: %+v", c)
	}
}
