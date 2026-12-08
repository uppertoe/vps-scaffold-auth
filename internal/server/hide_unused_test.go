package server

import (
	"context"
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The admin pages hide what explains a feature until the feature is used:
// the card settings and the Apps key's red row until a card is made or the
// manifest declares a card page or role, the key's amber row until guests or
// a network hold a role, the invitations table's header until an invitation
// is sent, and the feed wording and step until GROUP_FEEDS names a feed.

// hideAdmin is appsAdmin with the given manifest.
func hideAdmin(t *testing.T, manifest string) (*Server, *client) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	ranges, err := config.ParseNetworkRanges("Office=10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	srv, sender := testServerNoStaff(t, func(c *config.Config) {
		c.AppRolesFile = path
		c.NetworkRanges = ranges
		c.NetworkNames = config.NetworkNamesAsWritten("Office=10.0.0.0/8")
		c.AdminEmails = []string{"admin@example.com", "boss@example.com"}
	})
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	return srv, c
}

func page(t *testing.T, c *client, path string) string {
	t.Helper()
	rec := c.get(path, nil)
	if rec.Code != 200 {
		t.Fatalf("GET %s = %d", path, rec.Code)
	}
	return html.UnescapeString(rec.Body.String())
}

// checkShown fails for each want missing from body when shown, or present
// when not.
func checkShown(t *testing.T, where, body string, shown bool, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if got := strings.Contains(body, w); got != shown {
			t.Errorf("%s: shown(%q) = %t, want %t", where, w, got, shown)
		}
	}
}

func mustCardMade(t *testing.T, srv *Server) {
	t.Helper()
	if _, err := srv.store.CreateBreakGlassCode(context.Background(), store.BreakGlassCode{
		Label: "Kit 1", App: "caffeine", Role: "user", TokenEnc: "e1", TokenHash: "t1",
	}); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
}

const (
	cardSettingsText = "Card sessions"
	cardNoticeText   = "When a card is used"
	cardSaveText     = "Save settings"
	logoCardText     = "The site logo is shown on the sign-in pages and as the site's icon, and on every card whose design uses the site logo. PNG, JPEG or SVG, under 2 MB."
	logoPlainText    = "The site logo is shown on the sign-in pages and as the site's icon. The file must be a PNG, JPEG or SVG image under 2 MB."
	redRowText       = "Red tokens admit whoever carries a break-glass card, who is not identified."
	amberRowText     = "Amber tokens admit strangers, or people who have not signed in."
)

func TestCardSettingsHiddenUntilACardIsMade(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, c := hideAdmin(t, testAppRolesWithPaths)
	body := page(t, c, "/admin/settings")
	checkShown(t, "settings, no card", body, false, cardSettingsText, cardNoticeText, cardSaveText, logoCardText)
	checkShown(t, "settings, no card", body, true, logoPlainText, "Save the site logo")

	mustCardMade(t, srv)
	body = page(t, c, "/admin/settings")
	checkShown(t, "settings, a card", body, true, cardSettingsText, cardNoticeText, cardSaveText, logoCardText)
	checkShown(t, "settings, a card", body, false, logoPlainText)
}

// A withdrawn card still counts: the feature has been used.
func TestCardSettingsShownForAWithdrawnCard(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, c := hideAdmin(t, testAppRolesWithPaths)
	if _, err := srv.store.CreateBreakGlassCode(context.Background(), store.BreakGlassCode{
		Label: "Old kit", App: "caffeine", Role: "user", TokenEnc: "e1", TokenHash: "t1", Status: store.BreakGlassRevoked,
	}); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	checkShown(t, "settings, a withdrawn card", page(t, c, "/admin/settings"), true, cardSettingsText)
	checkShown(t, "apps, a withdrawn card", page(t, c, "/admin/apps"), true, redRowText)
}

// A manifest that declares a card page shows the card settings, the key's
// red row and the picker's card heading before any card is made.
func TestCardsShownWhenTheManifestDeclaresThem(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, c := hideAdmin(t, testAppRolesWithPaths+"@card-page\tcaffeine\t/\tHome\n")
	checkShown(t, "settings", page(t, c, "/admin/settings"), true, cardSettingsText, logoCardText)
	checkShown(t, "apps", page(t, c, "/admin/apps"), true, redRowText)
	checkShown(t, "caffeine", page(t, c, "/admin/apps/caffeine"), true, `<div class="kind">People and cards</div>`)
}

func TestAppsKeyRedRowHiddenUntilACardIsMade(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, c := hideAdmin(t, testAppRolesWithPaths)
	checkShown(t, "apps, no card", page(t, c, "/admin/apps"), false, redRowText)
	mustCardMade(t, srv)
	checkShown(t, "apps, a card", page(t, c, "/admin/apps"), true, redRowText)
}

func TestAppsKeyAmberRowHiddenUntilGuestsOrANetworkHoldARole(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	for _, holder := range []store.RoleAssignment{
		{App: "caffeine", Role: "user", Kind: store.AssignGuests},
		{App: "caffeine", Role: "user", Kind: store.AssignNetwork, Ref: "Office"},
	} {
		srv, c := hideAdmin(t, testAppRolesWithPaths)
		checkShown(t, "apps, unused", page(t, c, "/admin/apps"), false, amberRowText)
		mustAssign(t, srv, holder)
		srv.forgetRoles()
		checkShown(t, "apps, "+holder.Kind, page(t, c, "/admin/apps"), true, amberRowText)
	}
}

// The picker offers no card here, so its heading names people only.
func TestPickerHeadingNamesCardsOnlyWhenItOffersOne(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, c := hideAdmin(t, testAppRolesWithPaths)
	body := page(t, c, "/admin/apps/caffeine")
	checkShown(t, "caffeine", body, false, "People and cards")
	checkShown(t, "caffeine", body, true, `<div class="kind">People</div>`)
}

func TestInvitationsHeaderHiddenUntilAnInvitationIsSent(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	const header = `<div class="rrow colhead"><div>Address</div>`
	srv, c := hideAdmin(t, testAppRolesWithPaths)
	body := page(t, c, "/admin/invitations")
	checkShown(t, "invitations, none", body, false, header)
	checkShown(t, "invitations, none", body, true, msgInvitesNone)

	now := time.Now()
	if _, err := srv.store.CreateInvitations(context.Background(), []store.Invitation{{
		Email: "k.lee@example.org", App: "caffeine", Role: "user", TokenHash: "h", CreatedBy: "admin@example.com",
		CreatedAt: now, SentAt: now, ExpiresAt: now.Add(inviteTTL),
	}}, nil); err != nil {
		t.Fatal(err)
	}
	srv.forgetRoles()
	body = page(t, c, "/admin/invitations")
	checkShown(t, "invitations, one", body, true, header, "k.lee@example.org")
	checkShown(t, "invitations, one", body, false, msgInvitesNone)
}

func TestFeedWordingHiddenUntilAFeedIsConfigured(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	const (
		f1   = "Each list is kept by hand."
		f2   = "A list is kept by hand, or filled from a feed."
		step = "How the list is kept"
	)
	srv, c := hideAdmin(t, testAppRolesWithPaths)
	checkShown(t, "groups, no feed", page(t, c, "/admin/groups"), true, f1, "No organisation has been created yet.")
	checkShown(t, "groups, no feed", page(t, c, "/admin/groups"), false, f2, "such as the roster", "No organisations yet.")
	checkShown(t, "new group, no feed", page(t, c, "/admin/groups/new"), false, step, "From a feed")

	srv.cfg.GroupFeeds = []config.GroupFeed{{Group: "advisers", URL: "https://feed.invalid/", Token: testFeedToken}}
	checkShown(t, "groups, a feed", page(t, c, "/admin/groups"), true, f2)
	checkShown(t, "groups, a feed", page(t, c, "/admin/groups"), false, f1)
	checkShown(t, "new group, a feed", page(t, c, "/admin/groups/new"), true, step, "By hand", "From a feed")
}

// What is kept: the sidebar's cards item, the Home tiles with the new card
// wording, the Invitations tab, the Guests option and the reach ladder.
func TestUnusedFeaturesKeptWhereProposed(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	_, c := hideAdmin(t, testAppRolesWithPaths)
	home := page(t, c, "/admin/")
	checkShown(t, "home", home, true, "Break-glass cards", "New card", "Make a card that opens one app for whoever carries it.", "Invite someone")
	checkShown(t, "home", home, false, "a room or a laboratory")
	checkShown(t, "apps", page(t, c, "/admin/apps"), true, "Reach, from the most people to the fewest", "Anyone carrying a break-glass card", "Anyone with an email address")
	checkShown(t, "caffeine", page(t, c, "/admin/apps/caffeine"), true, "Guests", "Invite by email")
}
