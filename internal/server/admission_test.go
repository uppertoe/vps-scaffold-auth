package server

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/policy"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// The admission step is given a card's status from the role data, so that
// policy.Decide admits a withdrawn card's session as a card nowhere.
func TestDecisionInputCarriesTheCardStatus(t *testing.T) {
	srv, _, c := cardsAdmin(t)
	id, _ := newCard(t, srv, c, "Assembly Lab 1", "/")
	r := httptest.NewRequest("GET", "/verify", nil)
	r.Header.Set(headerApp, "notebook")
	r.Header.Set("X-Forwarded-Host", "notebook.example.com")
	card := &session.Identity{Email: "Assembly Lab 1", Kind: session.KindBreakGlass, Card: id}

	in := srv.decisionInput(r, card, false, false)
	if in.Reader.Kind != policy.Card || in.Reader.Card == nil || !in.Reader.Card.Active || in.Reader.Card.App != "notebook" {
		t.Fatalf("active card = %+v, %+v", in.Reader, in.Reader.Card)
	}
	if d := policy.Decide(in); d.Outcome != policy.Allow || d.Reader != policy.ReaderCard {
		t.Errorf("active card in its app = %v as %q", d.Outcome, d.Reader)
	}
	if err := srv.store.RevokeBreakGlassCode(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	in = srv.decisionInput(r, card, false, false)
	if in.Reader.Card == nil || in.Reader.Card.Active {
		t.Fatalf("withdrawn card = %+v", in.Reader.Card)
	}
	if d := policy.Decide(in); d.Outcome == policy.Allow {
		t.Errorf("withdrawn card admitted as %q", d.Reader)
	}
}
