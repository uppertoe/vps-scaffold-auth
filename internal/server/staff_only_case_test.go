package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// mixedCaseSeniorList writes, as manual SQL could, a list stored as "Senior"
// holding editor of lab, with the stranger and a staff address on it. No form
// of the gateway's writes a name in that case.
func mixedCaseSeniorList(t *testing.T, srv *Server) {
	t.Helper()
	testGuardApp(t, srv, "lab")
	srv.appRoles.Apps["lab"].Roles["editor"] = "Editor"
	srv.appRoles.Apps["lab"].RoleOrder = append(srv.appRoles.Apps["lab"].RoleOrder, "editor")
	testRawSQL(t, srv,
		`INSERT INTO groups (name, label, kind, created_at) VALUES ('Senior', '', 'list', 1)`,
		`INSERT INTO group_members (group_name, email, created_at) VALUES ('Senior', '`+strangerAddr+`', 1)`,
		`INSERT INTO group_members (group_name, email, created_at) VALUES ('Senior', 'user@example.com', 1)`,
		`INSERT INTO role_assignments (app, role, kind, ref, created_at) VALUES ('lab', 'editor', 'list', 'Senior', 1)`,
	)
	srv.forgetRoles()
}

// The minimised case from the differential test (PR #236): a guest on a
// staff-only list stored in mixed case is refused the list's role at
// /verify, and the list is not among the guest's groups.
func TestGuestOnAMixedCaseStaffOnlyListIsRefused(t *testing.T) {
	standardOnly(t)
	srv, sender := guestServer(t)
	mixedCaseSeniorList(t, srv)
	c := newClient(t, srv.Handler())
	loginGuest(t, c, sender, strangerAddr)

	rec := c.get("/verify", roleGuard("lab", "editor"))
	if rec.Code == http.StatusOK {
		t.Fatalf("a guest on the staff-only list Senior was admitted as %q", rec.Header().Get("Remote-Roles"))
	}
	if g := sessionOf(t, srv, c).Groups; strings.Contains(strings.ToLower(g), "senior") {
		t.Errorf("the guest's groups %q keep the staff-only list", g)
	}
	staffOnly, _ := srv.staffOnlyLists(context.Background())
	if !staffOnly["senior"] {
		t.Errorf("staff-only lists = %v, want senior among them", staffOnly)
	}
	if reason, ok := srv.targetRefusal(context.Background(), "Senior"); !ok || reason != refusedAppRole {
		t.Errorf("Senior refused = %v %q, want refused as staff only", ok, reason)
	}
}

// Staff on the same list keep its role: the canonical names match on both
// sides.
func TestStaffOnAMixedCaseListHoldItsRole(t *testing.T) {
	standardOnly(t)
	srv, sender := testServer(t)
	mixedCaseSeniorList(t, srv)
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)

	rec := c.get("/verify", roleGuard("lab", "editor"))
	if rec.Code != http.StatusOK {
		t.Fatalf("staff on Senior at lab/editor = %d, want 200", rec.Code)
	}
	if g := sessionOf(t, srv, c).Groups; !strings.Contains(g, "senior") {
		t.Errorf("groups = %q, want senior", g)
	}
}
