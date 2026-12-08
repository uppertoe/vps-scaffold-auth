package server

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func TestRemovedAppPageGivesNothingOnReviewOrEdit(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := appsAdmin(t)
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "cms", Role: "editor", Kind: store.AssignPerson, Ref: "daniel@example.org", How: store.AssignedByAdmin})
	tok := csrfOf(t, c, "/admin/apps/cms")
	form := url.Values{"csrf": {tok},
		"roles": {"user", "editor"}, "r.user": {"guests:", "domain:staff"}, "r.editor": {"domain:staff"},
		"p.user": {"x@example.org|"}, "pa.user": {"y@example.org"}, "pa.editor": {"y@example.org"},
		"person": {"z@example.org"}, "person_role": {"editor"},
		"take": {"editor|person|daniel@example.org", "user|person|other@example.org"},
	}
	for _, p := range []string{"/admin/apps/cms/review", "/admin/apps/cms/edit"} {
		f := url.Values{}
		for k, v := range form {
			f[k] = v
		}
		f["c"] = []string{"give|editor|person|evil@example.org|0"}
		rec := c.postForm(p, f)
		for _, v := range changeValues(rec.Body.String()) {
			if strings.HasPrefix(v, "give") {
				t.Errorf("%s offers give %q", p, v)
			}
		}
		t.Logf("%s -> %d values %q", p, rec.Code, changeValues(rec.Body.String()))
	}
	// cross-app take via save on stand-in
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "admin", Kind: store.AssignPerson, Ref: "daniel@example.org", How: store.AssignedByAdmin})
	c.postForm("/admin/apps/cms/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/cms")}, "c": {"take|admin|person|daniel@example.org|0", "give|user|guests||0", "give|user|domain|staff|0"}})
	if as, _ := srv.store.ListRoleAssignments(context.Background(), "caffeine"); len(as) != 1 {
		t.Errorf("caffeine touched: %+v", as)
	}
	if as, _ := srv.store.ListRoleAssignments(context.Background(), "cms"); len(as) != 1 {
		t.Errorf("cms changed: %+v", as)
	}
	// path-encoded names
	for _, p := range []string{"/admin/apps/..%2Fcaffeine", "/admin/apps/cms%2F..", "/admin/apps/%63ms"} {
		rec := c.get(p, nil)
		t.Logf("%s -> %d %s", p, rec.Code, rec.Header().Get("Location"))
	}
}
