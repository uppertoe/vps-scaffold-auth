// Package refgen is the shared test kit of the reference model: the world
// the model speaks about, the structure-aware generator that builds cases in
// it, and the reference rules for who is staff and which lists are staff only
// (G33, G34). It imports nothing from the gateway, so the policy tests and
// the server tests can both use it, and neither inherits the other's
// assumptions.
package refgen

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type App struct {
	Name      string
	Hosts     []string
	Roles     []string // every declared role, the user role included
	CardRoles []string // the declared roles only a card can hold
	// Tenant opts the app into workspaces (a @tenant line): nothing app-wide
	// gives a role in it. The default world has none; the staff cases do.
	Tenant bool
}

func (a *App) Declares(role string) bool { return slices.Contains(a.Roles, role) }
func (a *App) IsCardRole(role string) bool {
	return slices.Contains(a.CardRoles, role)
}
func (a *App) Serves(host string) bool { return host != "" && slices.Contains(a.Hosts, host) }

// Grant kinds, as the documents name them (design-docs/who-can-reach-what.md).
const (
	GkPerson  = "person"
	GkList    = "list"
	GkDomain  = "domain"
	GkNetwork = "network"
	GkGuests  = "guests"
)

type Grant struct {
	App, Role, Kind, Ref string
	// Until ends a person grant; zero means it never ends. Only a person
	// grant is given an end (the documents give no end to the others).
	Until time.Time
}

// Current: "a person assignment counts until its end". AMBIGUOUS at the
// instant of the end itself: the model reads the end as the first instant
// the grant no longer counts.
func (g Grant) Current(now time.Time) bool { return g.Until.IsZero() || now.Before(g.Until) }

const (
	RkNone = iota
	RkStaff
	RkMember
	RkGuest
	RkCard
	RkUnknown
	RkSmoke
)

type Reader struct {
	Kind  int
	Email string // or a card's label
	Lists []string
	Addr  netip.Addr
	// Marker words the session's groups also carry (user, admin, guest).
	// The model never looks at them: they are not lists.
	Markers []string
	// The card, for a card session. HasCard false means the role data holds
	// no card by the session's card ID.
	HasCard    bool
	CardApp    string
	CardRole   string
	CardActive bool
	Renewed    bool
}

type Guard struct {
	Named      bool
	App, Role  string // Role "" means the user role
	Host       string
	Person     bool
	DotSegment bool
	OlderGuard bool
}

type Case struct {
	Now         time.Time
	Apps        []App
	Domains     map[string][]string // domain group -> domains
	Networks    map[string][]netip.Prefix
	Grants      []Grant
	Reader      Reader
	Guard       Guard
	Unavailable bool
}

// AppNamed is the app of that name, or nil.
func (c Case) AppNamed(name string) *App {
	for i := range c.Apps {
		if c.Apps[i].Name == name {
			return &c.Apps[i]
		}
	}
	return nil
}

// ManifestText is the app roles manifest of apps, in the file's own format:
// one line for each role, then a @card-role line for each card role and a
// @tenant line for each @tenant app.
func ManifestText(apps []App) string {
	var b strings.Builder
	for _, a := range apps {
		for _, r := range a.Roles {
			fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", a.Name, r, strings.ToUpper(r[:1])+r[1:], strings.Join(a.Hosts, ","))
		}
		for _, r := range a.CardRoles {
			fmt.Fprintf(&b, "@card-role\t%s\t%s\n", a.Name, r)
		}
		if a.Tenant {
			fmt.Fprintf(&b, "@tenant\t%s\n", a.Name)
		}
	}
	return b.String()
}
