package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

// The App feeds page has its own sub-tab under Settings, which counts the
// feeds waiting, as Home and the Settings gear do; the Overview lists them
// as needing attention; and the Access log keeps only a link to the page.
func TestReadersPageMenuOverviewAndAccessLink(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender := fileReadersServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)

	home := c.get("/admin/", nil).Body.String()
	count := `<span class="navcount"><span class="vh">: </span>2</span>`
	if !strings.Contains(home, `<a href="/admin/" aria-current="page" title="Digest has asked for feeds of two groups.">`) ||
		!strings.Contains(home, `<span class="vh">Settings</span>`+count+`</a>`) {
		t.Error("Home and the Settings gear do not count the waiting approvals")
	}
	tabs := c.get("/admin/settings", nil).Body.String()
	if !strings.Contains(tabs, `<a href="/admin/app-feeds" title="Digest has asked for feeds of two groups.">App feeds`+count+`</a>`) {
		t.Error("the App feeds sub-tab does not count the waiting approvals")
	}
	if row := homeRow(t, home, "Digest has asked for feeds of two groups."); !strings.Contains(row, `<a class="hm-btn" href="/admin/app-feeds">Review</a>`) {
		t.Error("Home does not list the waiting approvals with Review")
	}

	access := c.get("/admin/access", nil).Body.String()
	if strings.Contains(access, "/admin/member-readers/") || strings.Contains(access, "<h2>Feeds to apps</h2>") ||
		!strings.Contains(access, `<p class="muted">Feeds of group members to apps are listed on the <a href="/admin/app-feeds">App feeds</a> page.</p>`) {
		t.Error("the Access log still holds the approvals, or does not link to them")
	}

	// Once nothing waits, the count and the Overview line go.
	ctx := context.Background()
	for _, g := range []string{"coordinators", "leads"} {
		srv.store.ApproveMemberReader(ctx, "digest", g, "admin@example.com", srv.now())
	}
	home = c.get("/admin/", nil).Body.String()
	tabs = c.get("/admin/settings", nil).Body.String()
	if !strings.Contains(tabs, `<a href="/admin/app-feeds">App feeds</a>`) || strings.Contains(home, `class="navcount"`) || strings.Contains(tabs, `class="navcount"`) || strings.Contains(home, "has asked for") {
		t.Error("the menu or the Overview still shows approvals waiting")
	}
	if page := c.get("/admin/app-feeds", nil).Body.String(); !strings.Contains(page, "No app is waiting for a feed to start.") {
		t.Error("the page does not say that nothing is waiting")
	}
}

// Without any reader, neither the page nor its menu item nor the link exists.
func TestReadersPageOffWithoutReaders(t *testing.T) {
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	if rec := c.get("/admin/app-feeds", nil); rec.Code != http.StatusNotFound {
		t.Errorf("the page without readers = %d", rec.Code)
	}
	for _, p := range []string{"/admin/", "/admin/access"} {
		if strings.Contains(c.get(p, nil).Body.String(), "/admin/app-feeds") {
			t.Errorf("%s links to the member readers page without readers", p)
		}
	}
}

// One row per pair, waiting rows first, then feeding, each with the same four
// cells; a missing group is shown as missing, with nothing to do.
func TestReadersPageRows(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _ := testServerWith(t, func(c *config.Config) {
		c.MemberReaders = []config.MemberReader{
			{App: "alpha", Token: otherToken, Groups: []string{"ghost", "zeds"}},
			{App: "digest", Token: digestToken, Groups: []string{"coordinators"}},
		}
	})
	ctx := context.Background()
	srv.store.CreateGroup(ctx, "coordinators", "")
	srv.store.CreateGroup(ctx, "zeds", "Zed team")
	addGroupMember(ctx, srv.store, "zeds", "amy@example.com")
	srv.store.ApproveMemberReader(ctx, "digest", "coordinators", "admin@example.com", srv.now())
	c := newClient(t, srv.Handler())
	loginAs(t, c, srv.sender.(*captureSender), "admin@example.com", nil)
	page := c.get("/admin/app-feeds", nil).Body.String()

	waiting := strings.Index(page, `<span class="l">Waiting to start</span>`)
	feeding := strings.Index(page, `<span class="l">Feeding</span>`)
	missing := strings.Index(page, `<span class="l">Group does not exist yet</span>`)
	if waiting < 0 || feeding < 0 || missing < 0 || !(waiting < feeding && feeding < missing) {
		t.Fatalf("rows out of order: waiting %d, feeding %d, missing %d", waiting, feeding, missing)
	}
	if strings.Count(page, `<div class="rrow">`) != 3 || strings.Count(page, `<div class="act">`) != 3 {
		t.Error("not one row of four cells per pair")
	}
	if !strings.Contains(page, `<a class="tok" href="/admin/groups/zeds" title="Zed team"><svg class="ico" aria-hidden="true"><use href="#k-list"/></svg><span class="l">Zed team</span><span class="n">1</span></a>`) {
		t.Error("the group is not drawn as a token with its kind and size")
	}
	if !strings.Contains(page, `<span class="tok static gone" title="This group does not exist yet.">`) {
		t.Error("the missing group is not shown as missing")
	}
	if !strings.Contains(page, `<div class="rstrip waiting" role="status"><i aria-hidden="true"></i><span>Alpha has asked for a feed of one group.</span></div>`) {
		t.Error("the strip does not say what is waiting")
	}

	// A confirmation for a pair that cannot be approved draws nothing.
	for _, q := range []string{"confirm=approve&app=alpha&group=ghost", "confirm=approve&app=digest&group=coordinators", "confirm=withdraw&app=alpha&group=zeds", "confirm=approve&app=alpha&group=Bad%20Name"} {
		if page := c.get("/admin/app-feeds?"+q, nil).Body.String(); strings.Contains(page, `action="/admin/member-readers/`) || strings.Contains(page, "rstrip ask") {
			t.Errorf("?%s drew a confirmation", q)
		}
	}
	// The confirmation swaps the row's action cell, and the strip asks.
	page = c.get("/admin/app-feeds?"+url.Values{"confirm": {"approve"}, "app": {"alpha"}, "group": {"zeds"}}.Encode(), nil).Body.String()
	if !strings.Contains(page, `<div class="rrow hit">`) || !strings.Contains(page, `<div class="rstrip ask" role="status"><i aria-hidden="true"></i><span>Starting the feed sends Alpha the email address of everyone in Zed team, and keeps Alpha up to date as the group changes.</span></div>`) ||
		!strings.Contains(page, `<a class="btnlink quiet" href="/admin/app-feeds">Cancel</a>`) {
		t.Error("the confirmation is not drawn in place")
	}
	// The result names the group by its label, in the strip.
	csrf := adminCSRF(t, c, "/admin/app-feeds?confirm=approve&app=alpha&group=zeds")
	c.postForm("/admin/member-readers/approve", url.Values{"csrf": {csrf}, "app": {"alpha"}, "group": {"zeds"}})
	page = c.get("/admin/app-feeds", nil).Body.String()
	if !strings.Contains(page, `<span>The feed of Zed team to Alpha has started.</span>`) || !strings.Contains(page, `<span class="l">Feeding</span>`) {
		t.Error("the result does not name the group by its label")
	}
}

// The waiting line names the app when one app waits, and counts the feeds
// when several apps do.
func TestFeedsWaitingLine(t *testing.T) {
	for _, c := range []struct {
		apps []string
		want string
	}{
		{[]string{"wiki"}, "Wiki has asked for a feed of one group."},
		{[]string{"wiki", "wiki", "wiki"}, "Wiki has asked for feeds of three groups."},
		{[]string{"wiki", "rota", "wiki"}, "Three feeds are waiting to start."},
	} {
		l := feedsWaitingLine(c.apps)
		if got := l.Name + l.After; got != c.want || l.Link != "/admin/app-feeds" {
			t.Errorf("%v = %q, want %q", c.apps, got, c.want)
		}
	}
}
