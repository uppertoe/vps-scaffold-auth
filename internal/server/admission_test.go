package server

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/policy"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// The admission step is given a card's status from the role data, so that
// policy.Decide admits a withdrawn card's session as a card nowhere.
func TestDecisionInputCarriesTheCardStatus(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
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

// Every session kind maps to a reader kind of its own in decisionInput: each
// constant session.Kind* declares, and the ordinary sign-in (""). The
// constants are read from the session package's source, so a kind added
// there without a mapping fails here, rather than falling to the default
// case, which refuses it at every guard. A kind the switch does not know is
// refused, never decided as a request with no session.
func TestDecisionInputMapsEverySessionKind(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir("../session")
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{"(ordinary)": ""}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join("../session", e.Name()), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		{
			for _, decl := range f.Decls {
				gd, ok := decl.(*ast.GenDecl)
				if !ok || gd.Tok != token.CONST {
					continue
				}
				for _, spec := range gd.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, name := range vs.Names {
						if !strings.HasPrefix(name.Name, "Kind") || i >= len(vs.Values) {
							continue
						}
						if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
							v, _ := strconv.Unquote(lit.Value)
							kinds[name.Name] = v
						}
					}
				}
			}
		}
	}
	if len(kinds) < 4 {
		t.Fatalf("found only %v in the session package", kinds)
	}
	srv, _, _ := cardsAdmin(t)
	r := httptest.NewRequest("GET", "/verify", nil)
	r.Header.Set(headerApp, "notebook")
	r.Header.Set("X-Forwarded-Host", "notebook.example.com")
	seen := map[policy.Kind]string{}
	for name, kind := range kinds {
		got := srv.decisionInput(r, &session.Identity{Email: "a@example.com", Kind: kind}, false, false).Reader.Kind
		if got == policy.Unknown || got == policy.NoSession {
			t.Errorf("session kind %s (%q) is not mapped in decisionInput", name, kind)
		}
		if other, dup := seen[got]; dup {
			t.Errorf("session kinds %s and %s map to the same reader kind", name, other)
		}
		seen[got] = name
	}
	in := srv.decisionInput(r, &session.Identity{Email: "a@example.com", Kind: "from_a_later_build"}, false, false)
	if in.Reader.Kind != policy.Unknown {
		t.Fatalf("an unknown kind = %v, want policy.Unknown", in.Reader.Kind)
	}
	if d := policy.Decide(in); d.Outcome != policy.Denied || d.Reason != policy.ReasonUnknownKind {
		t.Errorf("an unknown kind = %v (%s), want refused", d.Outcome, d.Reason)
	}
}
