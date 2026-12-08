package server

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

const seedManifest = "lab\tuser\tUser\tlab.{$DOMAIN}\n" +
	"lab\teditor\tEditor\tlab.{$DOMAIN}\n" +
	"lab\temergency\tEmergency\tlab.{$DOMAIN}\n" +
	"@card-role\tlab\temergency\n"

// seedServer is a server with the lab manifest, a network named ward, TOTP
// on, and nobody staff until a seed makes them so.
func seedServer(t *testing.T) (*Server, *captureSender) {
	t.Helper()
	manifest := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(manifest, []byte(seedManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	return testServerNoStaff(t, func(c *config.Config) {
		c.AppRolesFile = manifest
		c.TOTPEnabled = true
		c.NetworkRanges = map[string][]netip.Prefix{"ward": {netip.MustParsePrefix("10.9.0.0/16")}}
	})
}

func mustSeed(t *testing.T, srv *Server, body string) SeedResult {
	t.Helper()
	f, err := ParseSeedFile(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.Seed(context.Background(), f)
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return res
}

// fullSeed names every section and every kind of grant.
const fullSeed = `{
  "domain_groups": [
    {"label": "Example staff", "domains": ["example.com", "@Staff.Example.org"]}
  ],
  "lists": [
    {"name": "editors", "label": "Editors", "members": ["amy@example.com"]},
    {"label": "Visitors", "members": ["vic@outside.test"]}
  ],
  "people": [
    {"email": "Bob@Example.com", "lists": ["editors"],
     "roles": [{"app": "lab", "role": "editor", "until": "2099-12-31"}]}
  ],
  "grants": [
    {"app": "lab", "role": "user", "kind": "domain", "ref": "example-staff"},
    {"app": "lab", "role": "editor", "kind": "list", "ref": "editors"},
    {"app": "lab", "role": "user", "kind": "list", "ref": "visitors"},
    {"app": "lab", "role": "user", "kind": "guests"},
    {"app": "lab", "role": "user", "kind": "network", "ref": "ward"},
    {"app": "lab", "role": "user", "kind": "person", "ref": "carol@outside.test"}
  ],
  "admin_totp": [{"email": "admin@example.com", "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"}]
}`

// seedState is everything a seed writes, for comparing two runs.
type seedState struct {
	Groups  []store.Group
	Domains map[string][]string
	Members map[string][]string
	Roles   []store.RoleAssignment
	Events  int
	TOTP    string
}

func readSeedState(t *testing.T, srv *Server) seedState {
	t.Helper()
	ctx := context.Background()
	var st seedState
	var err error
	if st.Groups, err = srv.store.ListGroups(ctx); err != nil {
		t.Fatal(err)
	}
	if st.Domains, err = srv.store.ListGroupDomains(ctx); err != nil {
		t.Fatal(err)
	}
	st.Members = map[string][]string{}
	for _, g := range st.Groups {
		if st.Members[g.Name], err = srv.store.ListGroupMembers(ctx, g.Name); err != nil {
			t.Fatal(err)
		}
	}
	if st.Roles, err = srv.store.ListRoleAssignments(ctx, ""); err != nil {
		t.Fatal(err)
	}
	events, err := srv.store.ListAdminEvents(ctx, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	st.Events = len(events)
	st.TOTP, _, _ = srv.store.GetTOTPSecret(ctx, "admin@example.com")
	return st
}

// Every kind of grant is made, with the groups and members it names, and
// every change is recorded as the seed's.
func TestSeedEveryKind(t *testing.T) {
	srv, sender := seedServer(t)
	res := mustSeed(t, srv, fullSeed)
	ctx := context.Background()

	st := readSeedState(t, srv)
	if !reflect.DeepEqual(st.Domains["example-staff"], []string{"example.com", "staff.example.org"}) {
		t.Errorf("domains: %v", st.Domains)
	}
	if !reflect.DeepEqual(st.Members["editors"], []string{"amy@example.com", "bob@example.com"}) || !reflect.DeepEqual(st.Members["visitors"], []string{"vic@outside.test"}) {
		t.Errorf("members: %v", st.Members)
	}
	got := map[string]store.RoleAssignment{}
	for _, a := range st.Roles {
		got[a.Role+" "+a.Kind+" "+a.Ref] = a
	}
	for _, k := range []string{
		"user domain_group example-staff", "editor list editors", "user list visitors", "user guests ",
		"user network ward", "user person carol@outside.test", "editor person bob@example.com",
	} {
		if _, ok := got[k]; !ok {
			t.Errorf("no assignment %q in %v", k, st.Roles)
		}
	}
	if len(got) != 7 {
		t.Errorf("%d assignments, want 7", len(got))
	}
	bob := got["editor person bob@example.com"]
	if want := time.Date(2100, 1, 1, 0, 0, 0, 0, srv.tzloc()); !bob.Until.Equal(want) || bob.How != store.AssignedByAdmin {
		t.Errorf("bob's role: until %v, how %q", bob.Until, bob.How)
	}

	events, err := srv.store.ListAdminEvents(ctx, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Three groups made, two domains, three members, seven grants and one
	// authenticator.
	if len(events) != 16 || res.Changes != 16 {
		t.Fatalf("%d events, %d changes, want 16", len(events), res.Changes)
	}
	for _, e := range events {
		if e.Actor != SeedActor {
			t.Errorf("event %+v is not the seed's", e)
		}
		if strings.Contains(e.Detail, "JBSWY3DP") {
			t.Errorf("an event carries the secret: %+v", e)
		}
	}
	// The seed sends no email.
	time.Sleep(50 * time.Millisecond)
	sender.mu.Lock()
	n := len(sender.notices) + len(sender.sent)
	if sender.last != nil {
		n++
	}
	sender.mu.Unlock()
	if n != 0 {
		t.Errorf("the seed sent %d emails", n)
	}
	// Staff now sign in, through the seeded domain group.
	if !srv.known(ctx, "zed@staff.example.org") || srv.known(ctx, "vic@outside.test") {
		t.Error("the domain group's grant does not decide who is staff")
	}
}

// A second run changes nothing and records nothing.
func TestSeedIdempotent(t *testing.T) {
	srv, _ := seedServer(t)
	mustSeed(t, srv, fullSeed)
	before := readSeedState(t, srv)
	if res := mustSeed(t, srv, fullSeed); res.Changes != 0 {
		t.Fatalf("the second run made %d changes", res.Changes)
	}
	if after := readSeedState(t, srv); !reflect.DeepEqual(before, after) {
		t.Fatalf("the second run changed the state:\n%+v\n%+v", before, after)
	}
	// A changed end date or label is a change, and only that.
	changed := strings.Replace(strings.Replace(fullSeed, "2099-12-31", "2098-06-30", 1), `"Editors"`, `"Editors and fellows"`, 1)
	if res := mustSeed(t, srv, changed); res.Changes != 2 {
		t.Fatalf("changing an end date and a label made %d changes, want 2", res.Changes)
	}
}

// Each fault the admin pages refuse is refused, and a fault found before
// anything is written leaves the database as it was.
func TestSeedRefusals(t *testing.T) {
	staff := `"domain_groups": [{"name": "staff", "domains": ["example.com"]}]`
	staffGrant := `{"app": "lab", "role": "user", "kind": "domain", "ref": "staff"}`
	cases := []struct {
		name, body, want string
	}{
		{"an undeclared app", `{"grants": [{"app": "nope", "role": "user", "kind": "guests"}]}`, "not declared in APP_ROLES_FILE"},
		{"an undeclared role", `{"grants": [{"app": "lab", "role": "owner", "kind": "guests"}]}`, `declares no role "owner"`},
		{"a card role", `{"grants": [{"app": "lab", "role": "emergency", "kind": "person", "ref": "a@example.com"}]}`, "card role"},
		{"an unknown kind", `{"grants": [{"app": "lab", "role": "user", "kind": "domain_group", "ref": "x"}]}`, "is not person, list, domain"},
		{"guests above User", `{"grants": [{"app": "lab", "role": "editor", "kind": "guests"}]}`, "only the User role"},
		{"a network above User", `{"grants": [{"app": "lab", "role": "editor", "kind": "network", "ref": "ward"}]}`, "only the User role"},
		{"an unknown network", `{"grants": [{"app": "lab", "role": "user", "kind": "network", "ref": "lobby"}]}`, "NETWORK_RANGES names no network"},
		{"an end date for a group", `{` + staff + `, "grants": [{"app": "lab", "role": "user", "kind": "domain", "ref": "staff", "until": "2099-01-01"}]}`, "only a person's role"},
		{"a past end date", `{"grants": [{"app": "lab", "role": "user", "kind": "person", "ref": "a@example.com", "until": "2001-01-01"}]}`, msgPersonPastDate},
		{"a bad date", `{"grants": [{"app": "lab", "role": "user", "kind": "person", "ref": "a@example.com", "until": "31/12/2099"}]}`, msgPersonBadDate},
		{"a bad address", `{"grants": [{"app": "lab", "role": "user", "kind": "person", "ref": "not an address"}]}`, msgPersonNotAddress},
		{"a public email provider", `{"domain_groups": [{"name": "mail", "domains": ["gmail.com"]}]}`, "public email provider"},
		{"a bad domain", `{"domain_groups": [{"name": "mail", "domains": ["not a domain"]}]}`, "is not an email domain"},
		{"no domains", `{"domain_groups": [{"name": "mail", "domains": []}]}`, "at least one domain"},
		{"a reserved name", `{"lists": [{"name": "admin"}]}`, "reserved"},
		{"the name new", `{"lists": [{"label": "New"}]}`, "reserved"},
		{"a bad name", `{"lists": [{"name": "Two words"}]}`, "not a usable group name"},
		{"a group named twice", `{"lists": [{"name": "a"}], "domain_groups": [{"name": "a", "domains": ["example.com"]}]}`, "named twice"},
		{"a member of no list", `{"people": [{"email": "a@example.com", "lists": ["ghosts"]}]}`, `no list named "ghosts"`},
		{"a bad member", `{"lists": [{"name": "a", "members": ["nobody"]}]}`, "is not an email address"},
		{"a list given as a domain", `{"lists": [{"name": "a"}], "grants": [{"app": "lab", "role": "user", "kind": "domain", "ref": "a"}]}`, "is a list group in the file"},
		{"a grant twice", `{"grants": [{"app": "lab", "role": "user", "kind": "guests"}, {"app": "lab", "role": "user", "kind": "guests"}]}`, "named twice"},
		{"a secret for someone not an admin", `{"admin_totp": [{"email": "amy@example.com", "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"}]}`, "not in ADMIN_EMAILS"},
		{"a secret that is not base32", `{"admin_totp": [{"email": "admin@example.com", "secret": "not-base32!"}]}`, "not base32"},
		{"a short secret", `{"admin_totp": [{"email": "admin@example.com", "secret": "JBSWY3DP"}]}`, "not base32"},
		{"a secret under 160 bits", `{"admin_totp": [{"email": "admin@example.com", "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PX"}]}`, "at least 20 bytes"},
		{"an administrator named twice", `{"admin_totp": [{"email": "admin@example.com", "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"}, {"email": "Admin@Example.com", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}]}`, "named twice"},
		// Refused as the grant is made: these leave earlier changes.
		{"a domain group that does not exist", `{"grants": [{"app": "lab", "role": "user", "kind": "domain", "ref": "nowhere"}]}`, "there is no such holder"},
		{"an outsider on a staff-only list (G34)", `{` + staff + `, "lists": [{"name": "eds", "members": ["vic@outside.test"]}], "grants": [` + staffGrant + `, {"app": "lab", "role": "editor", "kind": "list", "ref": "eds"}]}`,
			fmt.Sprintf(msgGiveListOutsiders, "eds")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, _ := seedServer(t)
			f, err := ParseSeedFile(strings.NewReader(c.body))
			if err != nil {
				t.Fatal(err)
			}
			before := readSeedState(t, srv)
			_, err = srv.Seed(context.Background(), f)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if after := readSeedState(t, srv); before.Events == after.Events && !reflect.DeepEqual(before, after) {
				t.Fatal("the state changed with no record")
			}
		})
	}
}

// Checks made before any write leave the database untouched.
func TestSeedRefusalWritesNothing(t *testing.T) {
	srv, _ := seedServer(t)
	before := readSeedState(t, srv)
	body := strings.Replace(fullSeed, `"kind": "network", "ref": "ward"`, `"kind": "network", "ref": "lobby"`, 1)
	f, err := ParseSeedFile(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Seed(context.Background(), f); err == nil {
		t.Fatal("an unknown network was accepted")
	}
	if after := readSeedState(t, srv); !reflect.DeepEqual(before, after) {
		t.Fatalf("a refused file changed the state:\n%+v\n%+v", before, after)
	}
}

// The staff-only list rule (G34) holds in both orders: an outsider is not
// added to a list that holds a role above User, and a list that has an
// outsider on it is not given one.
func TestSeedStaffOnlyLists(t *testing.T) {
	srv, _ := seedServer(t)
	mustSeed(t, srv, `{
	  "domain_groups": [{"name": "staff", "domains": ["example.com"]}],
	  "lists": [{"name": "eds", "members": ["amy@example.com"]}],
	  "grants": [{"app": "lab", "role": "user", "kind": "domain", "ref": "staff"},
	             {"app": "lab", "role": "editor", "kind": "list", "ref": "eds"}]
	}`)
	f, _ := ParseSeedFile(strings.NewReader(`{"lists": [{"name": "eds", "members": ["vic@outside.test"]}]}`))
	if _, err := srv.Seed(context.Background(), f); err == nil || !strings.Contains(err.Error(), "staff only") {
		t.Fatalf("an outsider was added to a staff-only list: %v", err)
	}
	members, _ := srv.store.ListGroupMembers(context.Background(), "eds")
	if !reflect.DeepEqual(members, []string{"amy@example.com"}) {
		t.Fatalf("members: %v", members)
	}
	// Staff may still be added.
	if res := mustSeed(t, srv, `{"lists": [{"name": "eds", "members": ["bo@example.com"]}]}`); res.Changes != 1 {
		t.Fatalf("adding staff made %d changes", res.Changes)
	}
}

// A group that already exists as the other kind is refused.
func TestSeedGroupKindClash(t *testing.T) {
	srv, _ := seedServer(t)
	mustSeed(t, srv, `{"lists": [{"name": "team"}]}`)
	f, _ := ParseSeedFile(strings.NewReader(`{"domain_groups": [{"name": "team", "domains": ["example.com"]}]}`))
	if _, err := srv.Seed(context.Background(), f); err == nil || !strings.Contains(err.Error(), "already exists as a list group") {
		t.Fatalf("err = %v", err)
	}
}

// The authenticator secret is sealed with DATA_ENCRYPTION_KEY, as
// -totp-enroll seals it, and passes the admin step.
func TestSeedAdminTOTP(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := seedServer(t)
	const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	mustSeed(t, srv, `{"admin_totp": [{"email": "Admin@Example.com", "secret": "jbsw y3dp ehpk 3pxp jbsw y3dp ehpk 3pxp"}]}`)
	sealed, ok, err := srv.store.GetTOTPSecret(context.Background(), "admin@example.com")
	if err != nil || !ok {
		t.Fatalf("no secret stored: %v", err)
	}
	if strings.Contains(sealed, "JBSWY3DP") {
		t.Fatal("the secret is stored in the clear")
	}
	box, err := secretbox.New(testDataKey)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := box.Open(sealed); err != nil || plain != secret {
		t.Fatalf("the stored secret does not open with DATA_ENCRYPTION_KEY: %q, %v", plain, err)
	}

	c := newClient(t, srv.Handler())
	_, rec := passDoor(t, c, sender, &doorCodes{secret: secret}, nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://app.example.com/admin" {
		t.Fatalf("the admin step with the seeded secret: %d to %q: %.300s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if got := c.get("/admin/groups", nil); got.Code != http.StatusOK {
		t.Fatalf("the admin pages after the step: %d", got.Code)
	}
}
