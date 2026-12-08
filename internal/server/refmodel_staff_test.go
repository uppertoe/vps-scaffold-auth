package server

// The staff rules, run differentially. The reference rules in
// internal/testkit/refgen are written from G33 and G34 alone; the gateway's
// own computation is asked the same questions of a real store and a real
// manifest. The policy tests feed policy.Decide the staff-only lists from the
// same reference rules, so this test is what ties them to the gateway.

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
	"github.com/uppertoe/vps-scaffold-auth/internal/testkit/refgen"
)

func staffCases() (seeds []uint64, n int) {
	seeds, n = []uint64{1, 2, 3}, 80
	if s := os.Getenv("STAFF_CASES"); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			n = v
		}
	}
	return seeds, n
}

// stage builds a server holding the case's role data and returns the
// includes the store accepted. With unreadable set the role data has never
// been read: the store is closed before the first read.
func stageStaffCase(t *testing.T, c refgen.StaffCase, unreadable bool) (*Server, map[string][]string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(refgen.ManifestText(c.Apps)), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, _ := testServerNoStaff(t, func(cfg *config.Config) {
		cfg.AppRolesFile = path
		cfg.AdminEmails = c.Admins
	})
	ctx := context.Background()
	for _, g := range c.DomainGroups {
		if err := srv.store.CreateGroupOfKind(ctx, g, "", store.GroupKindDomain); err != nil {
			t.Fatal(err)
		}
		for _, d := range c.Domains[g] {
			if err := srv.store.AddGroupDomain(ctx, g, d); err != nil {
				t.Fatalf("domain %q: %v", d, err)
			}
		}
	}
	for _, l := range c.Lists {
		if err := srv.store.CreateGroupOfKind(ctx, l, "", store.GroupKindList); err != nil {
			t.Fatal(err)
		}
	}
	for _, g := range c.Grants {
		a := store.RoleAssignment{App: g.App, Role: g.Role, Kind: storeKind[g.Kind], Ref: g.Ref}
		if g.Kind == refgen.GkPerson {
			a.How = store.AssignedByAdmin
		}
		if err := addRoleAssignment(ctx, srv.store, a); err != nil {
			t.Fatalf("assign %+v: %v", g, err)
		}
	}
	includes := map[string][]string{}
	for _, in := range c.Includes {
		if srv.store.AddGroupInclude(ctx, in[0], in[1]) == nil { // a cycle is refused
			includes[in[0]] = append(includes[in[0]], in[1])
		}
	}
	srv.forgetRoles()
	if unreadable {
		srv.store.Close()
		srv.roleCache.ok, srv.roleCache.have, srv.roleCache.state = false, false, roleState{}
	}
	return srv, includes
}

func TestStaffRulesDifferentialAgainstGateway(t *testing.T) {
	// Standard build only: the manifest declares a @team app, which the demonstration build refuses to start with.
	standardOnly(t)
	seeds, n := staffCases()
	ctx := context.Background()
	var staff, outsiders, teamOnly, cardOnly int
	for _, seed := range seeds {
		for i := 0; i < n; i++ {
			c := refgen.GenStaffCase(seed, i)
			loaded := i%6 != 5 // some cases with role data that has never been read
			// Each case is a subtest, so the server it stages (its parsed templates
			// and its store) is released when the case ends, not at the end of the
			// whole test: 240 servers held together took over a gigabyte.
			t.Run("seed"+strconv.FormatUint(seed, 10)+"/case"+strconv.Itoa(i), func(t *testing.T) {
				srv, includes := stageStaffCase(t, c, !loaded)
				where := "seed " + strconv.FormatUint(seed, 10) + " index " + strconv.Itoa(i) + " loaded=" + strconv.FormatBool(loaded)

				// G34: the staff-only lists, and the groups refused to outsiders.
				if got, ok := srv.staffOnlyLists(ctx); ok != loaded {
					t.Fatalf("%s: roleDataLoaded = %v", where, ok)
				} else if want := refgen.StaffOnlyLists(c.Grants); loaded && !reflect.DeepEqual(got, want) {
					t.Fatalf("%s: staff-only lists: gateway %v, reference %v", where, sortedTrue(got), sortedTrue(want))
				}
				want := refgen.StaffOnly(c.Grants, includes, loaded)
				refused := srv.refusedTargets(ctx)
				if (refused.all != "") != want.All {
					t.Fatalf("%s: refused-all: gateway %q, reference %v", where, refused.all, want.All)
				}
				names := append(append(slices.Clone(c.Lists), c.DomainGroups...), "L1", " l2 ", "nonesuch", "Kitchen", " SENIOR ")
				names = append(names, c.Lookalikes...) // none of them is a group, so none is refused
				for _, g := range names {
					_, got := refused.reason(g)
					if got != want.Refuses(g) {
						t.Fatalf("%s: group %q refused: gateway %v, reference %v (includes %v)", where, g, got, want.Refuses(g), includes)
					}
				}

				// G33: who is staff.
				for _, e := range c.Emails {
					got, _ := srv.knownRoleChecked(ctx, e)
					isStaff := c.IsStaff(e, loaded)
					if (got != authz.RoleDeny) != isStaff {
						t.Fatalf("%s: %q is staff: gateway %v, reference %v", where, e, got != authz.RoleDeny, isStaff)
					}
					if isStaff {
						staff++
					} else {
						outsiders++
					}
					// G33 and G34: the lists an outsider keeps.
					for _, tier := range []string{"guest", "user"} {
						gotG := srv.withoutStaffOnlyListsForOutsider(ctx, e, tier, slices.Clone(c.Groups))
						wantG := c.WithoutStaffOnlyForOutsider(e, tier, c.Groups, includes, loaded)
						if strings.Join(gotG, ",") != strings.Join(wantG, ",") {
							t.Fatalf("%s: groups of %q on tier %s: gateway %v, reference %v", where, e, tier, gotG, wantG)
						}
					}
				}
				if loaded {
					// Count the cases the F2 rule turns on: a domain group whose
					// only roles are in a @team app, or only card roles.
					for _, g := range c.DomainGroups {
						var team, card, other bool
						for _, gr := range c.Grants {
							if gr.Kind != refgen.GkDomain || gr.Ref != g {
								continue
							}
							switch {
							case gr.App == "ledger":
								team = true
							case gr.App == "lab" && (gr.Role == "emergency" || gr.Role == "kiosk"):
								card = true
							default:
								other = true
							}
						}
						if team && !other && !card {
							teamOnly++
						}
						if card && !other && !team {
							cardOnly++
						}
					}
				}
			})
		}
	}
	t.Logf("staff %d, outsiders %d; domain groups holding only @team roles %d, only card roles %d", staff, outsiders, teamOnly, cardOnly)
	if staff == 0 || outsiders == 0 || teamOnly == 0 || cardOnly == 0 {
		t.Errorf("the generator has lost its aim: staff %d, outsiders %d, team-only %d, card-only %d", staff, outsiders, teamOnly, cardOnly)
	}
}

var storeKind = map[string]string{refgen.GkPerson: store.AssignPerson, refgen.GkList: store.AssignList, refgen.GkDomain: store.AssignDomainGroup,
	refgen.GkNetwork: store.AssignNetwork, refgen.GkGuests: store.AssignGuests}

func sortedTrue(m map[string]bool) []string {
	var out []string
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
