package server

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/otp"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// testCardRoleManifest is an app with an ordinary admin role and two roles
// kept for cards, Emergency and Drills, each guarding its own paths.
const testCardRoleManifest = "warehouse\tuser\tUser\twarehouse.{$DOMAIN}\n" +
	"warehouse\tadmin\tAdministrator\twarehouse.{$DOMAIN}\n" +
	"warehouse\temergency\tEmergency\twarehouse.{$DOMAIN}\n" +
	"warehouse\tdrills\tDrills\twarehouse.{$DOMAIN}\n" +
	"@label\twarehouse\tWarehouse\n" +
	"@card-role\twarehouse\temergency\n" +
	"@card-role\twarehouse\tdrills\n" +
	"@path\twarehouse\t/admin/*\tadmin\n" +
	"@path\twarehouse\t/emergency/*\temergency\n" +
	"@path\twarehouse\t/drills/*\tdrills\n" +
	"@path\twarehouse\t*\tuser\n" +
	"@card-page\twarehouse\t/emergency/start\tEmergency start\n" +
	"@card-page\twarehouse\t/drills/start\tDrill start\n" +
	"@card-page\twarehouse\t/home\tWarehouse home\n"

// cardRolesAdmin is a server with testCardRoleManifest, a domain group
// "staff" (example.com) holding Warehouse's User role, and a client signed in as
// an administrator. networks, when set, is NETWORK_RANGES; the test client
// connects from 10.0.0.1.
func cardRolesAdmin(t *testing.T, networks string) (*Server, *captureSender, *client) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(testCardRoleManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	ranges, err := config.ParseNetworkRanges(networks)
	if err != nil {
		t.Fatal(err)
	}
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.AppRolesFile = path
		c.AdminEmails = []string{"admin@example.com", "boss@example.com"}
		c.NetworkRanges = ranges
		c.NetworkNames = config.NetworkNamesAsWritten(networks)
	})
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	return srv, sender, c
}

// cardForm is the new-card form for Warehouse.
func cardForm(t *testing.T, srv *Server, c *client, label, role, page string) url.Values {
	t.Helper()
	f := url.Values{"csrf": {csrfOf(t, c, "/admin/break/new")}, "label": {label}, "app": {"warehouse"},
		"page.warehouse": {page}, "design": {strconv.FormatInt(firstDesign(t, srv).ID, 10)}}
	if role != "" {
		f.Set("role.warehouse", role)
	}
	return f
}

// newWarehouseCard makes a Warehouse card through the form and returns it and its
// token.
func newWarehouseCard(t *testing.T, srv *Server, c *client, label, role, page string) (store.BreakGlassCode, string) {
	t.Helper()
	rec := c.postForm("/admin/break", cardForm(t, srv, c, label, role, page))
	if rec.Code != http.StatusFound {
		t.Fatalf("create %s/%s = %d: %s", role, page, rec.Code, html.UnescapeString(rec.Body.String()))
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(rec.Header().Get("Location"), "/admin/break/"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ := srv.store.GetBreakGlassCode(context.Background(), id)
	token, err := srv.secrets.Open(code.TokenEnc)
	if err != nil {
		t.Fatal(err)
	}
	return code, token
}

func warehouseGuard(role string) map[string]string { return roleGuard("warehouse", role) }

// A card holding a card role reaches the paths that role guards and
// nothing else: not the User paths, not an administrator's, not another
// card role's. Its Remote-Roles is the card role alone, and it is named as
// the card's location.
func TestCardRoleCardReachesOnlyItsRole(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "")
	code, token := newWarehouseCard(t, srv, admin, "Desk 7", "emergency", "/emergency/start")
	if code.Role != "emergency" || code.Redirect != "https://warehouse.example.com/emergency/start" {
		t.Fatalf("card = %+v", code)
	}
	c := newClient(t, srv.Handler())
	if rec := c.scan(token); rec.Code != http.StatusFound {
		t.Fatalf("scan = %d", rec.Code)
	}
	rec := c.get("/verify", warehouseGuard("emergency"))
	if rec.Code != http.StatusOK {
		t.Fatalf("card-role path = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Remote-Roles"); got != "emergency" {
		t.Errorf("Remote-Roles = %q, want emergency", got)
	}
	if got := rec.Header().Get("Remote-Email"); got != "breakglass:Desk 7" {
		t.Errorf("Remote-Email = %q", got)
	}
	if got := rec.Header().Get("Remote-User"); got != "breakglass:Desk 7" {
		t.Errorf("Remote-User = %q", got)
	}
	wantDenied(t, "a card-role card on a User path", c.get("/verify", warehouseGuard("")))
	wantDenied(t, "a card-role card on a User path, named", c.get("/verify", warehouseGuard("user")))
	wantDenied(t, "a card-role card on an admin path", c.get("/verify", warehouseGuard("admin")))
	wantDenied(t, "a card-role card on another card role's path", c.get("/verify", warehouseGuard("drills")))
}

// A card holding the User role behaves as cards always have: every User
// path, never an administrator's. It also reaches a card role's paths,
// since User is an ordinary role.
func TestUserCardBehavesAsBefore(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "")
	code, token := newWarehouseCard(t, srv, admin, "Desk 8", "", "/home")
	if code.Role != store.RoleUser {
		t.Fatalf("a form without a role made a card with role %q", code.Role)
	}
	c := newClient(t, srv.Handler())
	c.scan(token)
	for _, role := range []string{"", "user", "emergency"} {
		rec := c.get("/verify", warehouseGuard(role))
		if rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "user" {
			t.Errorf("User card on %q = %d %q, want 200 user", role, rec.Code, rec.Header().Get("Remote-Roles"))
		}
	}
	wantDenied(t, "a User card on an admin path", c.get("/verify", warehouseGuard("admin")))
}

// A named person with an ordinary role, and a visitor on a network given
// the User role, both reach a card role's paths.
func TestOrdinaryRolesReachCardRolePaths(t *testing.T) {
	srv, sender, _ := cardRolesAdmin(t, "RDH=10.0.0.0/8")
	mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})

	visitor := newClient(t, srv.Handler())
	rec := visitor.get("/verify", warehouseGuard("emergency"))
	if rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "user" {
		t.Errorf("network visitor on a card-role path = %d %q, want 200 user", rec.Code, rec.Header().Get("Remote-Roles"))
	}

	staff := newClient(t, srv.Handler())
	loginAs(t, staff, sender, "worker@example.com", nil)
	rec = staff.get("/verify", warehouseGuard("emergency"))
	if rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "user" {
		t.Errorf("named user on a card-role path = %d %q, want 200 user", rec.Code, rec.Header().Get("Remote-Roles"))
	}
	wantDenied(t, "a named user on an admin path", staff.get("/verify", warehouseGuard("admin")))
}

// The new-card form offers the app's card roles, checks the role and the
// page it opens, and caps the location's length.
func TestNewCardRoleChoiceAndRefusals(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := cardRolesAdmin(t, "")
	ctx := context.Background()

	body := html.UnescapeString(c.get("/admin/break/new?app=warehouse", nil).Body.String())
	for _, want := range []string{msgCardRoleHeading, msgCardRoleHint, msgCardRoleUserSays, fmt.Sprintf(msgCardRoleCardSays, "Emergency"),
		`name="role.warehouse" value="emergency"`, `name="role.warehouse" value="drills"`, fmt.Sprintf(msgCardPagesHintRoles, "Warehouse")} {
		if !strings.Contains(body, want) {
			t.Errorf("form lacks %q", want)
		}
	}
	if strings.Contains(body, `name="role.warehouse" value="admin"`) {
		t.Error("the form offers an ordinary role")
	}
	// Chosen from the app page's link, the role is checked, with a page it
	// reaches.
	body = c.get("/admin/break/new?app=warehouse&role=emergency", nil).Body.String()
	if !strings.Contains(body, `value="emergency" checked`) || !strings.Contains(body, `value="/emergency/start" checked`) {
		t.Error("the role from the link is not chosen with a page it reaches")
	}

	for name, tc := range map[string]struct{ role, page, want string }{
		"an ordinary role":                    {"admin", "/home", msgCardNoRole},
		"an undeclared role":                  {"ghost", "/home", msgCardNoRole},
		"a card role and a User page":         {"emergency", "/home", fmt.Sprintf(msgCardPageNeedsRole, "Emergency")},
		"a card role and another's card page": {"emergency", "/drills/start", fmt.Sprintf(msgCardPageNeedsRole, "Emergency")},
	} {
		rec := c.postForm("/admin/break", cardForm(t, srv, c, "Bay "+name, tc.role, tc.page))
		if rec.Code != http.StatusBadRequest || !strings.Contains(html.UnescapeString(rec.Body.String()), tc.want) {
			t.Errorf("%s: create = %d, want 400 with %q", name, rec.Code, tc.want)
		}
	}
	long := strings.Repeat("x", maxCardLabel+1)
	if rec := c.postForm("/admin/break", cardForm(t, srv, c, long, "", "/home")); rec.Code != http.StatusBadRequest || !strings.Contains(html.UnescapeString(rec.Body.String()), msgCardLocationTooLong) {
		t.Errorf("a long location: create = %d", rec.Code)
	}
	if codes, _ := srv.store.ListBreakGlassCodes(ctx); len(codes) != 0 {
		t.Fatalf("refused forms stored %+v", codes)
	}
	// A location of exactly the cap is accepted, and a User card may open
	// a card role's page.
	sender.reset()
	code, _ := newWarehouseCard(t, srv, c, strings.Repeat("y", maxCardLabel), "user", "/emergency/start")
	if code.Role != store.RoleUser {
		t.Errorf("card = %+v", code)
	}
	if mail := mailWithSubject(sender, "A break-glass card has been created for Warehouse"); len(mail) != 1 || !strings.Contains(mail[0].Text, " · User · ") {
		t.Errorf("emails = %+v", mail)
	}
}

// The card's page and the cards list show the card's role; replacing a card
// keeps it.
func TestCardRoleShownAndKeptOnReplace(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardRolesAdmin(t, "")
	ctx := context.Background()
	code, _ := newWarehouseCard(t, srv, c, "Desk 9", "emergency", "/emergency/start")
	page := html.UnescapeString(c.get("/admin/break/"+strconv.FormatInt(code.ID, 10), nil).Body.String())
	if !strings.Contains(page, "<dt>"+msgCardRoleFact+"</dt><dd><span>Emergency</span><span class=\"muted\"> · "+msgCardRoleForCards+"</span>") {
		t.Error("the card's page does not show its role")
	}
	if strings.Contains(page, "as a user") {
		t.Error("a card-role card's page says it opens the app as a user")
	}
	list := html.UnescapeString(c.get("/admin/break", nil).Body.String())
	if !strings.Contains(list, `<div data-label="Role">Emergency</div>`) {
		t.Error("the cards list does not show the role")
	}
	sid := "/admin/break/" + strconv.FormatInt(code.ID, 10)
	rec := c.postForm(sid+"/remint", url.Values{"csrf": {csrfOf(t, c, sid)}})
	if rec.Code != http.StatusFound {
		t.Fatalf("remint = %d", rec.Code)
	}
	after, _, _ := srv.store.GetBreakGlassCode(ctx, code.ID)
	if after.Role != "emergency" || after.App != "warehouse" || after.TokenHash == code.TokenHash {
		t.Errorf("after replacing: %+v", after)
	}
}

// A card whose role the app no longer keeps for cards opens nothing: its
// scan is refused, its live session is refused, and it is listed with the
// cards that open nothing, offered no replacement. A manifest change can
// narrow a card but never widen it.
func TestCardRoleUndeclaredOpensNothing(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "")
	code, token := newWarehouseCard(t, srv, admin, "Desk 10", "emergency", "/emergency/start")
	live := newClient(t, srv.Handler())
	live.scan(token)
	if rec := live.get("/verify", warehouseGuard("emergency")); rec.Code != http.StatusOK {
		t.Fatalf("before the change = %d", rec.Code)
	}

	// The snippet drops the @card-role line: emergency is now an ordinary
	// role, which no card may hold.
	m := roles.ParseManifest(strings.NewReader(strings.Replace(testCardRoleManifest, "@card-role\twarehouse\temergency\n", "", 1)), "example.com", nil)
	if m.CardRole("warehouse", "emergency") || !m.Has("warehouse", "emergency") {
		t.Fatal("manifest not changed as meant")
	}
	srv.appRoles = m
	srv.forgetRoles()

	wantDenied(t, "a live session of a card whose role is no longer a card role", live.get("/verify", warehouseGuard("emergency")))
	// Nor does the card stop the sign-in page declining other addresses.
	if loc := newClient(t, srv.Handler()).get("/verify", warehouseGuard("")).Header().Get("Location"); !strings.Contains(loc, "rqd=example.com") {
		t.Errorf("a card that opens nothing changes the sign-in hint: %q", loc)
	}
	wantDenied(t, "and on a User path", live.get("/verify", warehouseGuard("")))
	if !srv.opensNothing(code) {
		t.Fatal("the card does not open nothing")
	}
	fresh := newClient(t, srv.Handler())
	if rec := fresh.scan(token); rec.Code != http.StatusNotFound {
		t.Errorf("scan = %d, want the neutral 404", rec.Code)
	}
	if rec := fresh.get("/verify", warehouseGuard("emergency")); rec.Code == http.StatusOK {
		t.Error("a refused scan left a session that is admitted")
	}

	list := html.UnescapeString(admin.get("/admin/break", nil).Body.String())
	dead := list[strings.Index(list, msgLegacyHeading):]
	if !strings.Contains(dead, "Desk 10") || !strings.Contains(dead, msgCardRoleGoneNote) || strings.Contains(dead, msgLegacyNote) {
		t.Error("the card is not listed with the cards that open nothing, under its own note")
	}
	page := admin.get("/admin/break/"+strconv.FormatInt(code.ID, 10), nil).Body.String()
	if strings.Contains(page, "/remint") {
		t.Error("the card's page offers a replacement")
	}
	// The role removed from the manifest altogether also opens nothing.
	srv.appRoles = roles.ParseManifest(strings.NewReader(strings.Replace(testCardRoleManifest, "warehouse\temergency\tEmergency\twarehouse.{$DOMAIN}\n", "", 1)), "example.com", nil)
	if !srv.opensNothing(code) {
		t.Error("a card whose role is undeclared does not open nothing")
	}
}

// A card role is never given to a person, a list, a domain group, a
// network or guests: the page offers no picker for it, and a crafted form
// is refused at review and dropped at save.
func TestCardRoleCannotBeGiven(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardRolesAdmin(t, "RDH=10.0.0.0/8")
	ctx := context.Background()
	if err := srv.store.CreateGroupOfKind(ctx, "exec", "Executive", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	page := html.UnescapeString(c.get("/admin/apps/warehouse", nil).Body.String())
	for _, want := range []string{msgCardRoleRow, msgCardRoleNewCard, "/admin/break/new?app=warehouse&role=emergency", fmt.Sprintf(msgNeedsWithCardRoles, "Emergency"), fmt.Sprintf(msgNeedsWithCardRoles, "User")} {
		if !strings.Contains(page, want) {
			t.Errorf("app page lacks %q", want)
		}
	}
	for _, not := range []string{`id="pick-emergency"`, `name="roles" value="emergency"`, `data-role="emergency"`, `name="pa.emergency"`} {
		if strings.Contains(page, not) {
			t.Errorf("app page offers %q", not)
		}
	}

	refused := fmt.Sprintf(msgCardRoleNotGiven, "Emergency")
	for name, form := range map[string]url.Values{
		"a list":         {"roles": {"emergency"}, "r.emergency": {"list:exec"}},
		"a domain group": {"roles": {"emergency"}, "r.emergency": {"domain_group:staff"}},
		"a network":      {"roles": {"emergency"}, "r.emergency": {"network:rdh"}},
		"guests":         {"roles": {"emergency"}, "r.emergency": {"guests:"}},
		"a person":       {"pa.emergency": {"kim@partner.org"}},
		"a person token": {"p.emergency": {"kim@partner.org|"}},
		"the old form":   {"person": {"kim@partner.org"}, "person_role": {"emergency"}},
	} {
		form.Set("csrf", csrfOf(t, c, "/admin/apps/warehouse"))
		rec := c.postForm("/admin/apps/warehouse/review", form)
		body := html.UnescapeString(rec.Body.String())
		if rec.Code != http.StatusBadRequest || !strings.Contains(body, refused) {
			t.Errorf("%s: review = %d, want 400 with the refusal", name, rec.Code)
		}
	}
	// A change crafted straight onto the save is dropped.
	for _, v := range []string{"give|emergency|list|exec|0", "give|emergency|person|kim@partner.org|0", "give|emergency|network|rdh|0", "give|emergency|domain_group|staff|0"} {
		rec := c.postForm("/admin/apps/warehouse/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/warehouse")}, "c": {v}})
		if rec.Code != http.StatusOK || !strings.Contains(html.UnescapeString(rec.Body.String()), "Nothing has been changed") {
			t.Errorf("save %s = %d", v, rec.Code)
		}
	}
	as, _ := srv.store.ListRoleAssignments(ctx, "warehouse")
	for _, a := range as {
		if a.Role == "emergency" {
			t.Errorf("a card role was given: %+v", a)
		}
	}
	// Nor is it offered or accepted for an invitation.
	if strings.Contains(c.get("/admin/invitations/new", nil).Body.String(), "warehouse:emergency") {
		t.Error("the invitation form offers a card role")
	}
	form := url.Values{"csrf": {csrfOf(t, c, "/admin/invitations/new")}, "addresses": {"kim@partner.org"}, "role": {"warehouse:emergency"}, "access": {"permanent"}}
	rec := c.postForm("/admin/invitations/check", form)
	if !strings.Contains(html.UnescapeString(rec.Body.String()), msgInviteNoRole) {
		t.Errorf("an invitation to a card role was not refused: %d", rec.Code)
	}
	rec = c.postForm("/admin/invitations", form)
	if invs, _ := srv.store.ListInvitations(ctx); len(invs) != 0 {
		t.Errorf("an invitation to a card role was sent (%d): %+v", rec.Code, invs)
	}
}

// Assignments of a role that has since become a card role give nothing,
// are listed apart with their Remove, keep a list staff only, and make
// nobody staff or able to sign in.
func TestCardRoleLeftoversGiveNothing(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, c := cardRolesAdmin(t, "")
	ctx := context.Background()
	if err := srv.store.CreateGroupOfKind(ctx, "exec", "Executive", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	if err := addGroupMember(ctx, srv.store, "exec", "x@partner.org"); err != nil {
		t.Fatal(err)
	}
	mustDomainGroup(t, srv, "partners", "partner.org")
	for _, a := range []store.RoleAssignment{
		{App: "warehouse", Role: "emergency", Kind: store.AssignPerson, Ref: "p@partner.org", How: store.AssignedByAdmin, CreatedBy: "admin@example.com"},
		{App: "warehouse", Role: "emergency", Kind: store.AssignList, Ref: "exec"},
		{App: "warehouse", Role: "emergency", Kind: store.AssignDomainGroup, Ref: "partners"},
	} {
		mustAssign(t, srv, a)
	}
	st := srv.roleData(ctx)
	if !st.staffOnly["exec"] {
		t.Error("a list given a card role is no longer staff only")
	}
	if st.staff["partner.org"] {
		t.Error("a domain group given only a card role makes its domain staff")
	}
	for _, addr := range []string{"p@partner.org", "x@partner.org", "y@partner.org"} {
		if srv.mayHoldRoleNow(ctx, addr, true) {
			t.Errorf("%s may sign in through a card role", addr)
		}
	}
	// A person signed in another way holds nothing by it.
	mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "admin", Kind: store.AssignPerson, Ref: "p@partner.org", How: store.AssignedByAdmin, CreatedBy: "admin@example.com"})
	p := newClient(t, srv.Handler())
	loginAs(t, p, sender, "p@partner.org", nil)
	if rec := p.get("/verify", warehouseGuard("emergency")); rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "admin" {
		t.Errorf("Remote-Roles = %q, want admin alone", rec.Header().Get("Remote-Roles"))
	}

	world, err := srv.loadRolesWorld(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if live := world.live("warehouse", "emergency"); len(live) != 0 {
		t.Errorf("the admin pages count card-role assignments as giving the role: %+v", live)
	}
	page := html.UnescapeString(c.get("/admin/apps/warehouse", nil).Body.String())
	for _, want := range []string{msgCardRoleLeftHeading, msgCardRoleLeftNote + " " + msgLeftoverStaffOnly,
		`name="take" value="emergency|person|p@partner.org"`, `name="take" value="emergency|list|exec"`, `name="take" value="emergency|domain_group|partners"`} {
		if !strings.Contains(page, want) {
			t.Errorf("app page lacks %q", want)
		}
	}
	if b := html.UnescapeString(c.get("/admin/apps", nil).Body.String()); !strings.Contains(b, `<a href="/admin/apps/warehouse">Warehouse</a>`+msgCardRoleLeftLine) {
		t.Error("the Apps page lacks the attention line")
	}
	if row := homeRow(t, c.get("/admin/", nil).Body.String(), fmt.Sprintf(msgWaitCardRoleTitle, "Warehouse")); !strings.Contains(row, `<a class="hm-btn" href="/admin/apps/warehouse">Open the app</a>`) {
		t.Error("Home lacks the card-role row and its Open the app")
	}
	review := reviewOf(t, c, "warehouse", url.Values{"take": {"emergency|list|exec"}})
	vals := changeValues(review)
	if len(vals) != 1 || vals[0] != "take|emergency|list|exec|0" {
		t.Fatalf("review values = %q", vals)
	}
	if rec := c.postForm("/admin/apps/warehouse/save", url.Values{"csrf": {csrfOf(t, c, "/admin/apps/warehouse")}, "c": vals}); rec.Code != http.StatusFound {
		t.Fatalf("save = %d", rec.Code)
	}
	if st := srv.roleData(ctx); st.staffOnly["exec"] {
		t.Error("the list is still staff only once its card-role assignment is removed")
	}
}

// The Apps overview counts everyone who reaches a card role's paths in its
// widest access, but never counts a card role as reaching the User paths.
func TestCardRoleWidestAccess(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, c := cardRolesAdmin(t, "")
	newWarehouseCard(t, srv, c, "Desk 11", "emergency", "/emergency/start")
	world, err := srv.loadRolesWorld(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a := srv.appRoles.Apps["warehouse"]
	user := srv.roleRow(world, a, "user", false, nil, nil)
	emergency := srv.roleRow(world, a, "emergency", false, nil, nil)
	drills := srv.roleRow(world, a, "drills", false, nil, nil)
	if user.Reach.level() != 3 || emergency.Reach.level() != 3 || drills.Reach.level() != 3 {
		t.Errorf("levels user %d emergency %d drills %d, want 3 each (the staff domain group)", user.Reach.level(), emergency.Reach.level(), drills.Reach.level())
	}
	for _, tok := range user.Tokens {
		if tok.Tone == "card" {
			t.Error("the User row counts a card-role card")
		}
	}
	if len(emergency.Tokens) != 1 || emergency.Tokens[0].Label != "One card" || emergency.CardsOnly != msgCardRoleRow {
		t.Errorf("emergency row = %+v", emergency)
	}
	if !drills.Nobody || drills.NobodyText != msgCardRoleNoCards {
		t.Errorf("drills row = %+v", drills)
	}
}

// An open invitation to a role that has since become a card role lets
// nobody in: its link is not recognised, and the address may not sign in
// by it.
func TestCardRoleInvitationGivesNothing(t *testing.T) {
	srv, _, _ := cardRolesAdmin(t, "")
	ctx := context.Background()
	now := time.Now()
	if _, err := srv.store.CreateInvitations(ctx, []store.Invitation{{
		Email: "k.lee@metro.example", App: "warehouse", Role: "emergency", TokenHash: otp.Hash("invite-token"), CreatedBy: "admin@example.com",
		CreatedAt: now, SentAt: now, ExpiresAt: now.Add(inviteTTL),
	}}, nil); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	if srv.mayHoldRoleNow(ctx, "k.lee@metro.example", true) {
		t.Error("an invitation to a card role lets its address sign in")
	}
	c := newClient(t, srv.Handler())
	if rec := c.get("/invite/invite-token", nil); rec.Code != http.StatusNotFound {
		t.Errorf("invitation link = %d, want 404", rec.Code)
	}
}

// The sign-in hint follows the ladder: a card that holds a card role is a
// reason not to decline an address on that role's paths, but not on the
// User paths; a card that holds the User role is a reason on both.
func TestCardRoleSignInHint(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "")
	visitor := newClient(t, srv.Handler())
	declines := func(role string) bool {
		loc := visitor.get("/verify", warehouseGuard(role)).Header().Get("Location")
		return strings.Contains(loc, "rqd=example.com")
	}
	if !declines("") || !declines("emergency") {
		t.Fatal("with only the staff domain group, the hint does not decline on the User or Emergency paths")
	}
	code, _ := newWarehouseCard(t, srv, admin, "Desk 12", "emergency", "/emergency/start")
	if !declines("") {
		t.Error("a card with the Emergency role stops the User paths declining other addresses")
	}
	if declines("emergency") {
		t.Error("a card with the Emergency role does not stop its own paths declining other addresses")
	}
	if err := srv.store.RevokeBreakGlassCode(context.Background(), code.ID); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	newWarehouseCard(t, srv, admin, "Desk 13", "user", "/home")
	if declines("") || declines("emergency") {
		t.Error("a card with the User role does not stop the User and Emergency paths declining other addresses")
	}
}

// A card holds exactly its one role: an Emergency card scanned inside a
// network given the User role gains nothing from the network.
func TestCardRoleCardInsideANetwork(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "RDH=10.0.0.0/8")
	mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	_, token := newWarehouseCard(t, srv, admin, "Desk 14", "emergency", "/emergency/start")
	c := newClient(t, srv.Handler()) // connects from 10.0.0.1, inside the network
	c.scan(token)
	rec := c.get("/verify", warehouseGuard("emergency"))
	if rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "emergency" {
		t.Errorf("Emergency card inside the network = %d %q, want 200 and exactly emergency", rec.Code, rec.Header().Get("Remote-Roles"))
	}
	wantDenied(t, "an Emergency card inside the network on a User path", c.get("/verify", warehouseGuard("")))
	// A User card holds user once, as before.
	_, desk := newWarehouseCard(t, srv, admin, "Desk 15", "user", "/home")
	d := newClient(t, srv.Handler())
	d.scan(desk)
	if rec := d.get("/verify", warehouseGuard("")); rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "user" {
		t.Errorf("User card inside the network = %d %q", rec.Code, rec.Header().Get("Remote-Roles"))
	}
}

// The start log names each card role and the paths it guards.
func TestCardRolesLoggedAtLoad(t *testing.T) {
	m := roles.ParseManifest(strings.NewReader(testCardRoleManifest+"warehouse\tquiet\tQuiet\twarehouse.{$DOMAIN}\n@card-role\twarehouse\tquiet\n"), "example.com", nil)
	var logs []string
	logCardRoles(m, func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	want := []string{
		`app roles: warehouse card role "emergency" guards /emergency/*; any ordinary role of the app reaches these paths as well`,
		`app roles: warehouse card role "drills" guards /drills/*; any ordinary role of the app reaches these paths as well`,
		`app roles: warehouse card role "quiet" guards no path`,
	}
	if strings.Join(logs, "\n") != strings.Join(want, "\n") {
		t.Errorf("logs:\n%s\nwant:\n%s", strings.Join(logs, "\n"), strings.Join(want, "\n"))
	}
}

// swapToAdminCardRole restarts srv's manifest with Warehouse's Administrator role
// kept for cards, as a snippet change and a restart would.
func swapToAdminCardRole(srv *Server) {
	srv.appRoles = roles.ParseManifest(strings.NewReader(testCardRoleManifest+"@card-role\twarehouse\tadmin\n"), "example.com", nil)
	srv.forgetRoles()
}

// An invitation begun before its role became a card role sends no code once
// it has, and is not accepted by a code sent before the change; resending it
// is refused.
func TestInvitationToARoleThatBecomesACardRole(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := cardRolesAdmin(t, "")
	ctx := context.Background()
	form := url.Values{"csrf": {csrfOf(t, admin, "/admin/invitations/new")}, "addresses": {"k.lee@metro.example"}, "role": {"warehouse:admin"}, "access": {"perm"}}
	if rec := admin.postForm("/admin/invitations", form); rec.Code != http.StatusFound {
		t.Fatalf("send = %d: %s", rec.Code, html.UnescapeString(rec.Body.String()))
	}
	invs, _ := srv.store.ListInvitations(ctx)
	if len(invs) != 1 {
		t.Fatalf("invitations = %+v", invs)
	}
	// Give the invitation a link this test knows.
	if err := srv.store.ResendInvitation(ctx, invs[0].ID, otp.Hash("tok-a"), time.Now(), time.Now().Add(inviteTTL), store.AdminEvent{Actor: "admin@example.com", Action: store.AdminActionInviteResend}); err != nil {
		t.Fatal(err)
	}

	// Begun before the change: the code is sent, then the role becomes a
	// card role, then the code is entered.
	p := newClient(t, srv.Handler())
	sender.reset()
	if rec := p.postForm("/invite/send", url.Values{"token": {"tok-a"}}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), msgInviteCodeTitle) {
		t.Fatalf("send the code = %d", rec.Code)
	}
	code := sender.code()
	swapToAdminCardRole(srv)
	p.postForm("/verify-code", url.Values{"code": {code}})
	if v, _, _ := srv.store.GetInvitation(ctx, invs[0].ID); !v.AcceptedAt.IsZero() {
		t.Error("an invitation to a role now kept for cards was accepted")
	}
	if as, _ := srv.store.ListRoleAssignments(ctx, "warehouse"); len(as) != 1 {
		t.Errorf("assignments = %+v, want only the staff group's", as)
	}

	// After the change, the link sends no code.
	q := newClient(t, srv.Handler())
	sender.reset()
	if rec := q.postForm("/invite/send", url.Values{"token": {"tok-a"}}); rec.Code != http.StatusNotFound || sender.code() != "" {
		t.Errorf("send the code after the change = %d, code sent %v", rec.Code, sender.code() != "")
	}

	// Resending is refused, and nothing is emailed.
	sender.reset()
	rec := admin.postForm("/admin/invitations/"+strconv.FormatInt(invs[0].ID, 10)+"/resend", url.Values{"csrf": {csrfOf(t, admin, "/admin/invitations/new")}})
	if rec.Code != http.StatusFound {
		t.Fatalf("resend = %d", rec.Code)
	}
	if page := html.UnescapeString(admin.get(rec.Header().Get("Location"), nil).Body.String()); !strings.Contains(page, msgInviteCardRole) {
		t.Error("the resend refusal is not shown")
	}
	if v, _, _ := srv.store.GetInvitation(ctx, invs[0].ID); v.TokenHash != otp.Hash("tok-a") {
		t.Error("the invitation was sent again")
	}
}

// A role now kept for cards sends no reminder of its end, names no
// organisation on a withdrawn card's page, and is no role in the address
// check.
func TestCardRoleLeftoverRemindersAndSentences(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "")
	ctx := context.Background()
	now := time.Now()
	srv.now = func() time.Time { return now }
	until := now.Add(5 * 24 * time.Hour)
	mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "drills", Kind: store.AssignPerson, Ref: "p@metro.example", How: store.AssignedByAdmin, CreatedBy: "admin@example.com", Until: until})
	srv.sendReminders(ctx)
	if first, err := srv.store.MarkReminderSent(ctx, "warehouse", "drills", "p@metro.example", until, now); err != nil || !first {
		t.Errorf("a reminder was recorded for a role kept for cards (%v)", err)
	}

	// Only a group given a card role holds anything in the card's app.
	if err := removeRoleAssignment(ctx, srv.store, "warehouse", "user", store.AssignDomainGroup, "staff"); err != nil {
		t.Fatal(err)
	}
	mustDomainGroup(t, srv, "metro", "metro.example")
	if _, err := srv.store.SetGroupOrg(ctx, "metro", "Metro"); err != nil {
		t.Fatal(err)
	}
	mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "drills", Kind: store.AssignDomainGroup, Ref: "metro"})
	code, _ := newWarehouseCard(t, srv, admin, "Desk 16", "emergency", "/emergency/start")
	if got := srv.signInSentence(ctx, code); got != "" {
		t.Errorf("sign-in sentence = %q, want none", got)
	}

	if body := html.UnescapeString(admin.get("/admin/people?email=p%40metro.example", nil).Body.String()); !strings.Contains(body, "p holds roles in 0 of ") {
		t.Error("the person view counts a role kept for cards")
	}
}

// At start, the gateway warns about each card role that still has
// assignments or open invitations, with their count.
func TestCardRoleAssignmentsWarnedAtStart(t *testing.T) {
	srv, _, _ := cardRolesAdmin(t, "")
	ctx := context.Background()
	if err := srv.store.CreateGroupOfKind(ctx, "exec", "Executive", store.GroupKindList); err != nil {
		t.Fatal(err)
	}
	mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "emergency", Kind: store.AssignList, Ref: "exec"})
	mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "emergency", Kind: store.AssignPerson, Ref: "p@metro.example", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "warehouse", Role: "admin", Kind: store.AssignList, Ref: "exec"})
	now := time.Now()
	if _, err := srv.store.CreateInvitations(ctx, []store.Invitation{{Email: "k@metro.example", App: "warehouse", Role: "emergency", TokenHash: "h", CreatedBy: "admin@example.com", CreatedAt: now, SentAt: now, ExpiresAt: now.Add(inviteTTL)}}, nil); err != nil {
		t.Fatal(err)
	}
	var logs []string
	srv.warnCardRoleAssignments(ctx, func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	if len(logs) != 1 || !strings.HasPrefix(logs[0], `WARNING: app roles: warehouse card role "emergency" still has 3 assignments or open invitations`) {
		t.Errorf("logs = %q", logs)
	}
	// Nothing to warn about, nothing logged.
	srv2, _, _ := cardRolesAdmin(t, "")
	logs = nil
	srv2.warnCardRoleAssignments(ctx, func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	if len(logs) != 0 {
		t.Errorf("logs = %q, want none", logs)
	}
}

// In another app, a card's session is answered as an anonymous visitor at
// the same address would be: a network that the other app gives its User
// role to admits it, with no identity, so that app never sees the card's
// label; outside the network the card reaches nothing there.
func TestCardInAnotherAppIsAnAnonymousVisitor(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _, admin := cardRolesAdmin(t, "RDH=10.0.0.0/8")
	srv.appRoles = roles.ParseManifest(strings.NewReader(testCardRoleManifest+"lab\tuser\tUser\tlab.{$DOMAIN}\n@path\tlab\t*\tuser\n"), "example.com", nil)
	srv.forgetRoles()
	mustAssign(t, srv, store.RoleAssignment{App: "lab", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	_, token := newWarehouseCard(t, srv, admin, "Desk 16", "emergency", "/emergency/start")
	c := newClient(t, srv.Handler()) // connects from 10.0.0.1, inside the network
	c.scan(token)
	rec := c.get("/verify", roleGuard("lab", ""))
	if rec.Code != http.StatusOK || rec.Header().Get("Remote-Roles") != "user" {
		t.Fatalf("card in another app inside the network = %d %q, want 200 and user", rec.Code, rec.Header().Get("Remote-Roles"))
	}
	for _, h := range []string{"Remote-User", "Remote-Email"} {
		if v, ok := rec.Header()[h]; !ok || len(v) != 1 || v[0] != "" {
			t.Errorf("%s = %q, want present and empty", h, rec.Header().Values(h))
		}
	}
	if v, ok := rec.Header()["Remote-Groups"]; ok {
		t.Errorf("Remote-Groups = %q, want none", v)
	}
	// Its own app is unchanged: the card still holds exactly its role there.
	if rec := c.get("/verify", warehouseGuard("emergency")); rec.Code != http.StatusOK || rec.Header().Get("Remote-Email") != "breakglass:Desk 16" {
		t.Errorf("card in its own app = %d %q", rec.Code, rec.Header().Get("Remote-Email"))
	}
}
