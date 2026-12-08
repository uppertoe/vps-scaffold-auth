package roles

import (
	"reflect"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// A person grant counts until its end: at the instant it ends it no longer
// holds the role, and an instant before it does.
func TestHeldPersonGrantEndsAtItsEnd(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		name  string
		until time.Time
		want  []string
	}{
		{"ends a nanosecond from now", now.Add(time.Nanosecond), []string{"admin"}},
		{"ends this instant", now, []string{}},
		{"ended a nanosecond ago", now.Add(-time.Nanosecond), []string{}},
		{"never ends", time.Time{}, []string{"admin"}},
	} {
		as := []store.RoleAssignment{{App: "enq", Role: "admin", Kind: store.AssignPerson, Ref: "p@gov.example", Until: c.until}}
		app := &App{Name: "enq", Roles: map[string]string{"user": "User", "admin": "Admin"}}
		got := Held(app, Subject{Session: true, Email: "p@gov.example"}, as, Env{Now: now})
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: Held = %v, want %v", c.name, got, c.want)
		}
	}
}

// A domain group covers the addresses at its own domains and no others: not
// a subdomain of one, and not a longer name that ends the same way.
func TestHeldDomainIsExact(t *testing.T) {
	env := Env{Domains: map[string][]string{"staff": {"rdh.org.example"}}, Now: time.Unix(1_800_000_000, 0)}
	as := []store.RoleAssignment{{App: "nd", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"}}
	app := &App{Name: "nd", Roles: map[string]string{"user": "User"}}
	for email, want := range map[string][]string{
		"a@rdh.org.example":          {"user"},
		"a@RDH.ORG.EXAMPLE":          {"user"},
		"a@sub.rdh.org.example":      {},
		"a@deep.sub.rdh.org.example": {},
		"a@xrdh.org.example":         {},
		"a@rdh.org.example.au":       {},
	} {
		if got := Held(app, Subject{Session: true, Email: email}, as, env); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: Held = %v, want %v", email, got, want)
		}
	}
}
