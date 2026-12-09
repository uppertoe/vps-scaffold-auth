package server

import (
	"context"
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The all-roles shape: every gated site is behind a role guard.
const testRDHRoles = "insights\tuser\tUser\tinsights.{$DOMAIN}\n" +
	"insights\tadmin\tAdministrator\tinsights.{$DOMAIN}\n" +
	"@label\tinsights\tReading insights\n" +
	"@path\tinsights\t*\tuser\n"

const testRDHAccess = "insights.{$DOMAIN}\troles\tinsights user admin\n" +
	"dept.{$DOMAIN}\tpublic\ta redirect to SharePoint, which signs people in itself\n"

func rdhServer(t *testing.T) (*Server, *client) {
	t.Helper()
	return rdhServerWith(t, nil)
}

func rdhServerWith(t *testing.T, adjust func(*config.Config)) (*Server, *client) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	roles, access := write("app-roles.tsv", testRDHRoles), write("route-access.tsv", testRDHAccess)
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.AppRolesFile, c.RouteAccessFile = roles, access
		c.AdminEmails = []string{"admin@example.com"}
		if adjust != nil {
			adjust(c)
		}
	})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	return srv, c
}

// unusedOnOverview returns the groups the Overview offers for deletion as
// unused, and whether it offered any.
func unusedOnOverview(t *testing.T, c *client) string {
	t.Helper()
	body := c.get("/admin/", nil).Body.String()
	_, after, ok := strings.Cut(body, "No app uses")
	if !ok {
		return ""
	}
	line, _, _ := strings.Cut(after, "</li>")
	return line
}

func mustGroup(t *testing.T, srv *Server, name string) {
	t.Helper()
	if err := srv.store.CreateGroupOfKind(context.Background(), name, "", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
}

// A server with every site on roles: the groups that hold roles, are fed, are
// included, are read by an app or are named by a setting run the site. Only
// a group nothing uses is offered for deletion, and the Groups pages agree.
// A card made for a group before app roles no longer keeps the group in use,
// since the card opens nothing.
func TestOverviewUnusedGroupsCountEveryUse(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, c := rdhServerWith(t, func(c *config.Config) {
		c.GroupFeeds = []config.GroupFeed{{Group: "rdh-fellows", URL: "https://feed.example.org/fellows", Token: testFeedToken}}
		c.MemberReadersFilePairs = map[string][]string{"insights": {"rdh-relievers"}}
	})
	ctx := context.Background()
	for _, g := range []string{"rdh-staff", "rdh-fellows", "rdh-trainees", "rdh-relievers", "leftover"} {
		mustGroup(t, srv, g)
	}
	// rdh-staff holds a role; rdh-trainees is included in rdh-staff;
	// rdh-fellows is a feed; rdh-relievers is read by an app.
	mustAssign(t, srv, store.RoleAssignment{App: "insights", Role: "user", Kind: store.AssignList, Ref: "rdh-staff"})
	if err := srv.store.AddGroupInclude(ctx, "rdh-staff", "rdh-trainees"); err != nil {
		t.Fatal(err)
	}

	line := unusedOnOverview(t, c)
	if !strings.Contains(line, "/admin/groups/leftover") {
		t.Errorf("the Overview does not offer the unused group leftover: %q", line)
	}
	for _, g := range []string{"rdh-staff", "rdh-fellows", "rdh-trainees", "rdh-relievers"} {
		if strings.Contains(line, "/admin/groups/"+g+"\"") {
			t.Errorf("the Overview offers %s for deletion as unused: %q", g, line)
		}
		page := c.get("/admin/groups/"+g, nil).Body.String()
		if strings.Contains(page, "Not used by any app") {
			t.Errorf("the page of %s says it is not used by any app", g)
		}
	}
	if page := c.get("/admin/groups/leftover", nil).Body.String(); !strings.Contains(page, "Not used by any app") {
		t.Error("the page of leftover does not say it is not used by any app")
	}

	// The role goes, and rdh-staff is unused; rdh-trainees is still
	// included in it, so it stays in use.
	if err := srv.store.RemoveGroupInclude(ctx, "rdh-staff", "rdh-trainees"); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.AddGroupInclude(ctx, "leftover", "rdh-trainees"); err != nil {
		t.Fatal(err)
	}
	if line := unusedOnOverview(t, c); strings.Contains(line, "/admin/groups/rdh-trainees\"") {
		t.Errorf("the Overview offers an included group for deletion: %q", line)
	}
}

// Every site behind a role guard is listed in "Who can reach what", pointing
// to its app's page, beside the sites open by design.
func TestAppsReachListsRoleGuardedSites(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, c := rdhServer(t)
	body := c.get("/admin/apps", nil).Body.String()
	_, table, ok := strings.Cut(body, "Who can reach what")
	if !ok {
		t.Fatal("the Apps page has no table of who can reach what")
	}
	for _, want := range []string{
		"insights.example.com",
		`App roles: see <a href="/admin/apps/insights">Reading insights</a>`,
		"dept.example.com",
		"Open to everyone",
		html.EscapeString(msgReachIntro),
	} {
		if !strings.Contains(table, want) {
			t.Errorf("the table lacks %q", want)
		}
	}
	if n := strings.Count(table, "App roles: see"); n != 1 {
		t.Errorf("insights is listed %d times, want once (two roles, one app)", n)
	}
}
