package server

import (
	"context"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The audit says each event's target and detail in words, and shows
// anything it does not recognise as recorded.
func TestAuditText(t *testing.T) {
	srv, _, _ := giveServer(t)
	w, err := srv.loadRolesWorld(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		e                    store.AdminEvent
		target, href, detail string
	}{
		{store.AdminEvent{Action: store.AdminActionSettingsUpdate, Target: "break_glass", Detail: "ttl=8h notify_emails=1 webhook=false"},
			"Break-glass settings", "", "Card sessions last 8 hours; card-use emails go to 1 address"},
		{store.AdminEvent{Action: store.AdminActionSettingsUpdate, Target: "break_glass", Detail: "ttl=2h webhook=true"},
			"Break-glass settings", "", "Card sessions last 2 hours; a webhook is called"},
		{store.AdminEvent{Action: store.AdminActionSettingsUpdate, Target: "break_glass", Detail: "ttl=0.5h notify_emails=0 webhook=true"},
			"Break-glass settings", "", "Card sessions last 30 minutes; card-use emails go to no address; a webhook is called"},
		{store.AdminEvent{Action: store.AdminActionSettingsUpdate, Target: "break_glass", Detail: "ttl=1h notify_emails=3 webhook=false"},
			"Break-glass settings", "", "Card sessions last 1 hour; card-use emails go to 3 addresses"},
		{store.AdminEvent{Action: store.AdminActionBreakRevoke, Target: "code#4", Detail: "Desk 7"}, "Desk 7", "/admin/break/4", ""},
		{store.AdminEvent{Action: store.AdminActionBreakRemint, Target: "code#12", Detail: "Workshop 3"}, "Workshop 3", "/admin/break/12", ""},
		{store.AdminEvent{Action: store.AdminActionBreakCreate, Target: "Desk 7", Detail: "app=planka role=emergency page=/emergency"}, "Desk 7", "", "Opens Planka as Emergency, at /emergency"},
		{store.AdminEvent{Action: store.AdminActionRoleGive, Target: "planka:owner", Detail: "person amy@example.com until 3 February 2027"},
			"Planka: Owner", "/admin/apps/planka", "amy@example.com, until 3 February 2027"},
		{store.AdminEvent{Action: store.AdminActionRoleTake, Target: "planka:user", Detail: "list fellows"}, "Planka: User", "/admin/apps/planka", "the list Fellows"},
		{store.AdminEvent{Action: store.AdminActionRoleGive, Target: "other:user", Detail: "domain_group staff"}, "Other app: User", "/admin/apps/other", "everyone in staff"},
		{store.AdminEvent{Action: store.AdminActionRoleGive, Target: "planka:user", Detail: "network rdh"}, "Planka: User", "/admin/apps/planka", "the RDH network"},
		{store.AdminEvent{Action: store.AdminActionRoleGive, Target: "planka:user", Detail: "guests "}, "Planka: User", "/admin/apps/planka", "anyone who signs up"},
		{store.AdminEvent{Action: store.AdminActionInviteCreate, Target: "planka:user", Detail: "k@else.org until 1 March 2027"}, "Planka: User", "/admin/apps/planka", "k@else.org, until 1 March 2027"},
		{store.AdminEvent{Action: store.AdminActionGroupAddMember, Target: "fellows", Detail: "amy@example.com"}, "Fellows", "/admin/groups/fellows", "amy@example.com"},
		{store.AdminEvent{Action: store.AdminActionGroupCreate, Target: "team", Detail: "list"}, "Team", "/admin/groups/team", "A list"},
		{store.AdminEvent{Action: store.AdminActionGroupDomainAdd, Target: "partners", Detail: "partner.org"}, "partners", "/admin/groups/partners", "@partner.org"},
		{store.AdminEvent{Action: store.AdminActionGroupSync, Target: "fellows", Detail: "added 2, removed 1 (accepted a held change)"}, "Fellows", "/admin/groups/fellows", "2 added, 1 removed (accepted a held change)"},
		{store.AdminEvent{Action: store.AdminActionSessionsEndAll, Detail: "12"}, "", "", "12 sessions"},
		{store.AdminEvent{Action: store.AdminActionPasskeysRemove, Target: "amy@example.com", Detail: "1"}, "amy@example.com", "", "1 passkey"},
		{store.AdminEvent{Action: store.AdminActionSessionEnd, Target: "amy@example.com", Detail: "iPhone"}, "amy@example.com", "", "On iPhone"},
		{store.AdminEvent{Action: store.AdminActionCardDesign, Target: "Desk 7", Detail: "design=Warehouse"}, "Desk 7", "", "The design Warehouse"},
		{store.AdminEvent{Action: store.AdminActionDesignSave, Target: "Warehouse", Detail: "size=A6"}, "Warehouse", "", "Printed at A6"},
		{store.AdminEvent{Action: store.AdminActionBrandingUpdate, Target: "global", Detail: "site logo"}, "The site logo", "", ""},
		// As recorded: an action from a newer build, an unknown app, a
		// detail that does not parse.
		{store.AdminEvent{Action: "future_action", Target: "x", Detail: "y=1"}, "x", "", "y=1"},
		{store.AdminEvent{Action: store.AdminActionRoleGive, Target: "gone:user", Detail: "person amy@example.com"}, "gone:user", "", "amy@example.com"},
		{store.AdminEvent{Action: store.AdminActionSettingsUpdate, Target: "break_glass", Detail: "something else"}, "Break-glass settings", "", "something else"},
	} {
		got := srv.auditText(w, tc.e)
		if got.Target != tc.target || got.TargetHref != tc.href || got.Detail != tc.detail {
			t.Errorf("%s %q %q = %+v, want %q %q %q", tc.e.Action, tc.e.Target, tc.e.Detail, got, tc.target, tc.href, tc.detail)
		}
	}
	// Without the role data, names are shown as recorded.
	if got := srv.auditText(nil, store.AdminEvent{Action: store.AdminActionRoleTake, Target: "planka:user", Detail: "list fellows"}); got.Detail != "the list fellows" {
		t.Errorf("without the role data = %+v", got)
	}
	// Every action the gateway records has a label.
	for _, a := range []string{store.AdminActionInviteCreate, store.AdminActionInviteResend, store.AdminActionInviteWithdraw, store.AdminActionInviteAccept,
		store.AdminActionGroupKeep, store.AdminActionPasskeysRemove, store.AdminActionGroupOrg, store.AdminActionGroupAddressForm} {
		if l := adminActionLabel(a); l == a || strings.Contains(l, "_") {
			t.Errorf("%s has no label", a)
		}
	}
}
