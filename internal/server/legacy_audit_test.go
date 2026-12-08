package server

import "testing"

// Audit rows written before the workspace was renamed the team keep their
// stored actions, and the audit page labels each as its renamed action.
func TestLegacyAuditActionsAreLabelled(t *testing.T) {
	for old, label := range map[string]string{
		"workspace_create":        msgTeamAuditCreate,
		"workspace_retire":        msgTeamAuditRetire,
		"workspace_member_add":    msgTeamAuditAdd,
		"workspace_member_remove": msgTeamAuditRemove,
		"workspace_role_give":     msgTeamAuditGive,
		"workspace_role_take":     msgTeamAuditTake,
	} {
		if got := adminActionLabel(old); got != label {
			t.Errorf("%s is labelled %q, want %q", old, got, label)
		}
	}
}
