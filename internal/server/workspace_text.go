// The words of the workspaces of a @tenant app: the choice page, its
// refusals, the admin page's Workspaces section, the audit, and the emails.
//
// PROVISIONAL: every string in this file awaits the owner's approval. None
// is reused from elsewhere, so that changing one here changes nothing else.
// Change them only with the owner's agreement.

package server

import "github.com/uppertoe/vps-scaffold-auth/internal/store"

// The choice page (/workspace) and its refusals.
const (
	msgWsChooseTitle  = "Choose a workspace"
	msgWsChooseLead   = "You are a member of more than one workspace in %s. Choose the workspace you want to work in."
	msgWsCurrentLabel = "You are working in this workspace:"
	msgWsOpenButton   = "Open this workspace"
	msgWsReturn       = "Return to %s without changing workspace"
	msgWsOneLead      = "You are a member of one workspace in %s."
	msgWsNoneTitle    = "No workspace is available"
	msgWsNone         = "You are not a member of any workspace in %s. If you expected to be, you can contact an administrator for assistance."
	msgWsNoAppTitle   = "No workspace to choose"
	msgWsNoApp        = "That address does not name an app that uses workspaces."
	msgWsRefusedTitle = "The workspace has not been opened"
	msgWsRefused      = "You are not a member of that workspace, so the gateway has not opened it."
	msgWsExpired      = "This page had expired, so the gateway has not opened a workspace. Open the page again and choose a workspace."
	msgWsBack         = "Choose a workspace"
)

// The app page's Workspaces section, for a @tenant app.
const (
	msgWsAdminHeading    = "Workspaces"
	msgWsAdminNote       = "Each workspace is a separate account in %s. A person holds a role only in the workspace where it is given."
	msgWsAdminNone       = "No workspace has been created in %s yet."
	msgWsAdminNoMembers  = "Nobody is a member of this workspace yet."
	msgWsAdminIDLabel    = "Workspace ID:"
	msgWsAdminIDHint     = "The app is sent the ID, which can never be changed or used again. Use lower-case letters, digits, - or _, starting with a letter."
	msgWsAdminNameLabel  = "Name:"
	msgWsAdminCreate     = "Create the workspace"
	msgWsAdminMember     = "Member"
	msgWsAdminRoles      = "Roles"
	msgWsAdminUntil      = "Until"
	msgWsAdminNoEnd      = "No end date"
	msgWsAdminNoRoles    = "No role yet"
	msgWsAdminAddLabel   = "Address of the person to add:"
	msgWsAdminAddUntil   = "End date (optional):"
	msgWsAdminAdd        = "Add the member"
	msgWsAdminRemove     = "Remove"
	msgWsAdminGive       = "Give the role"
	msgWsAdminTake       = "Take away"
	msgWsAdminRetire     = "Retire this workspace"
	msgWsAdminRetireAsk  = "Retiring %s removes every member and role in it, and its ID can never be used again."
	msgWsAdminRetireYes  = "Retire the workspace"
	msgWsAdminRetireKeep = "Keep the workspace"
	msgWsAdminRetired    = "Retired workspaces:"
	msgWsAdminLeftHead   = "Grants that give nothing here"
	msgWsAdminLeftNote   = "%s uses workspaces, so these grants to the whole app give nothing. Remove them."
	// The Apps page's and Home's attention line about those grants; the
	// line follows a link naming the app.
	msgWsLeftLine       = " uses workspaces and still has grants to the whole app, which give nothing."
	msgWsWaitLeftTitle  = "%s uses workspaces and still has grants to the whole app, which give nothing."
	msgWsWaitLeftDetail = "You can remove those grants on the app's page."
)

// The app page's refusals of a workspace change. Each says that nothing
// has been changed, and why.
const (
	msgWsBadID       = "The workspace has not been created, because its ID must start with a lower-case letter and use only lower-case letters, digits, - or _, up to 64 characters."
	msgWsNoName      = "The workspace has not been created, because it needs a name of up to 80 characters."
	msgWsIDUsed      = "The workspace has not been created, because %s has used the ID %s already."
	msgWsNotTenant   = "%s does not use workspaces, so nothing has been changed."
	msgWsNoSuch      = "Nothing has been changed, because that workspace does not exist or has been retired."
	msgWsBadAddress  = "The member has not been added, because the address is not a whole email address."
	msgWsBadDate     = "The member has not been added, because the end date is not a date."
	msgWsPastDate    = "The member has not been added, because the end date has passed."
	msgWsNotMember   = "The role has not been given, because that person is not a member of the workspace."
	msgWsNoSuchRole  = "The role has not been given, because %s does not declare it."
	msgWsAppWideRole = "%s uses workspaces, so a role in it can be given only to a member of a workspace. Nothing has been changed."
)

// The notices after a workspace change.
const (
	msgWsNoticeCreated = "The workspace has been created."
	msgWsNoticeRetired = "The workspace has been retired."
	msgWsNoticeAdded   = "The member has been added."
	msgWsNoticeRemoved = "The member has been removed."
	msgWsNoticeGiven   = "The role has been given."
	msgWsNoticeTaken   = "The role has been taken away."
)

// The emails to the other administrators, the audit's labels and words, and
// the access review's notice.
const (
	msgWsChangeSubject = "Workspaces in %s have changed"
	msgWsLineCreated   = "Workspace %s created"
	msgWsLineRetired   = "Workspace %s retired"
	msgWsLineAdded     = "%s added to workspace %s"
	msgWsLineAddedTill = "%s added to workspace %s, until %s"
	msgWsLineRemoved   = "%s removed from workspace %s"
	msgWsLineGiven     = "%s given %s in workspace %s"
	msgWsLineTaken     = "%s taken from %s in workspace %s"
	msgWsRoleIn        = "%s in the workspace %s"
	msgWsAuditCreate   = "Workspace created"
	msgWsAuditRetire   = "Workspace retired"
	msgWsAuditAdd      = "Workspace member added"
	msgWsAuditRemove   = "Workspace member removed"
	msgWsAuditGive     = "Workspace role given"
	msgWsAuditTake     = "Workspace role taken away"
)

func init() {
	adminNotices["ws-created"] = msgWsNoticeCreated
	adminNotices["ws-retired"] = msgWsNoticeRetired
	adminNotices["ws-added"] = msgWsNoticeAdded
	adminNotices["ws-removed"] = msgWsNoticeRemoved
	adminNotices["ws-given"] = msgWsNoticeGiven
	adminNotices["ws-taken"] = msgWsNoticeTaken
	adminActionLabels[store.AdminActionWorkspaceCreate] = msgWsAuditCreate
	adminActionLabels[store.AdminActionWorkspaceRetire] = msgWsAuditRetire
	adminActionLabels[store.AdminActionWorkspaceMemberAdd] = msgWsAuditAdd
	adminActionLabels[store.AdminActionWorkspaceMemberRemove] = msgWsAuditRemove
	adminActionLabels[store.AdminActionWorkspaceRoleGive] = msgWsAuditGive
	adminActionLabels[store.AdminActionWorkspaceRoleTake] = msgWsAuditTake
}
