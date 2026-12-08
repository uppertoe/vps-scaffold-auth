package server

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func roleEventCount(t *testing.T, srv *Server) int {
	t.Helper()
	events, err := srv.store.ListAdminEvents(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		if e.Action == store.AdminActionRoleGive || e.Action == store.AdminActionRoleTake {
			n++
		}
	}
	return n
}

// A take that names no assignment now held is dropped: it records no audit
// event and sends no notice, whatever bytes its fields carry.
func TestTakeOfUnheldAssignmentIsDropped(t *testing.T) {
	standardOnly(t)
	srv, sender, c := appsAdmin(t)
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignDomainGroup, Ref: "staff"})
	before := roleEventCount(t, srv)
	for name, v := range map[string]string{
		"unheld":  "take|admin|domain_group|other|0",
		"wrongrl": "take|user|domain_group|staff|0",
		"cr":      "take|admin|domain_group|staff\r|0",
		"long":    "take|admin|domain_group|" + strings.Repeat("x", 2000) + "|0",
		"longrl":  "take|" + strings.Repeat("r", 2000) + "|person|a@example.org|0",
	} {
		sender.reset()
		rec := c.postForm("/admin/apps/enquiries/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/enquiries")}, "c": {v}})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Nothing has been changed, so there is nothing to save.") {
			t.Errorf("%s: save = %d, want the nothing-to-save page", name, rec.Code)
		}
		if n := len(noticesAfter(sender, 0)); n != 0 {
			t.Errorf("%s: %d notices sent, want none", name, n)
		}
	}
	if n := roleEventCount(t, srv); n != before {
		t.Errorf("role events = %d, want %d", n, before)
	}
	as, _ := srv.store.ListRoleAssignments(context.Background(), "enquiries")
	if len(as) != 1 {
		t.Errorf("assignments = %+v, want the one held", as)
	}
}

// A workspace member removal or role take that names a bad address, an
// undeclared role or an invalid workspace ID is refused, and nothing is
// recorded or sent.
func TestWorkspaceRemoveAndTakeRefuseBadInput(t *testing.T) {
	standardOnly(t)
	srv, sender, _ := wsServer(t, nil)
	mustWorkspace(t, srv, "ledger", "north")
	mustMember(t, srv, "ledger", "north", "amy@example.com", time.Time{}, "user")
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	sender.reset()
	before, _ := srv.store.ListAdminEvents(context.Background(), 100, 0)
	noRole := fmt.Sprintf(msgWsNoSuchRoleTake, srv.appRoles.Apps["ledger"].Label)
	cases := []struct{ path, email, role, want string }{
		{"north/members/remove", "not an address", "", msgWsBadAddressRemove},
		{"north/members/remove", "amy@example.com\r\nBcc: x@example.com", "", msgWsBadAddressRemove},
		{"North/members/remove", "amy@example.com", "", msgWsNoSuch},
		{strings.Repeat("a", 65) + "/members/remove", "amy@example.com", "", msgWsNoSuch},
		{"north/roles/remove", "not an address", "admin", msgWsBadAddressRemove},
		{"north/roles/remove", "amy@example.com", "owner", noRole},
		{"north/roles/remove", "amy@example.com", strings.Repeat("r", 2000), noRole},
		{"north/roles/remove", "amy@example.com", "admin\r", noRole},
		{"%0d/roles/remove", "amy@example.com", "admin", msgWsNoSuch},
	}
	for _, tc := range cases {
		form := url.Values{"csrf": {csrfOf(t, admin, "/admin/apps/ledger")}, "email": {tc.email}, "role": {tc.role}}
		rec := admin.postForm("/admin/apps/ledger/workspaces/"+tc.path, form)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s %q %q: status %d, want 400", tc.path, tc.email, tc.role, rec.Code)
		}
		if !strings.Contains(html.UnescapeString(rec.Body.String()), tc.want) {
			t.Errorf("%s %q %q: the page does not say %q", tc.path, tc.email, tc.role, tc.want)
		}
	}
	after, _ := srv.store.ListAdminEvents(context.Background(), 100, 0)
	if len(after) != len(before) {
		t.Errorf("%d admin events recorded, want none", len(after)-len(before))
	}
	if n := len(noticesAfter(sender, 0)); n != 0 {
		t.Errorf("%d notices sent, want none", n)
	}
}
