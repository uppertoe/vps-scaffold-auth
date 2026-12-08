// The words of the teams of a @team app: the choice page, its
// refusals, the admin page's Teams section, the audit, and the emails.
//
// The owner approved every string in this file on 8 December 2026. None
// is reused from elsewhere, so that changing one here changes nothing else.
// Change them only with the owner's agreement.

package server

import "github.com/uppertoe/vps-scaffold-auth/internal/store"

// The choice page (/team) and its refusals.
const (
	msgTeamChooseTitle  = "Choose a team"
	msgTeamChooseLead   = "You are a member of more than one team in %s. Choose the team you want to work in."
	msgTeamCurrentLabel = "You are working in this team:"
	msgTeamOpenButton   = "Open this team"
	msgTeamReturn       = "Return to %s without changing team"
	msgTeamOneLead      = "You are a member of one team in %s."
	msgTeamNoneTitle    = "No team is available"
	msgTeamNone         = "If you expected to have access, you can contact an administrator for assistance."
	msgTeamRefusedTitle = "The team has not been opened"
	msgTeamRefused      = "You are not a member of that team, so the gateway has not opened it."
	msgTeamExpired      = "This page had expired, so the gateway has not opened a team. If you open the page again, you can choose a team."
	msgTeamBack         = "Choose a team"
)

// The app page's Teams section, for a @team app.
const (
	msgTeamAdminHeading    = "Teams"
	msgTeamAdminNote       = "Each team is a separate account in %s. A person holds a role only in the team where it is given."
	msgTeamAdminNone       = "No team has been created in %s yet."
	msgTeamAdminNoMembers  = "Nobody is a member of this team yet."
	msgTeamAdminIDLabel    = "Team ID:"
	msgTeamAdminIDHint     = "The gateway sends the ID to the app, and the ID can never be changed or used again. Use lower-case letters, digits, - or _, starting with a letter."
	msgTeamAdminNameLabel  = "Name:"
	msgTeamAdminCreate     = "Create the team"
	msgTeamAdminMember     = "Member"
	msgTeamAdminRoles      = "Roles"
	msgTeamAdminUntil      = "Until"
	msgTeamAdminNoEnd      = "No end date"
	msgTeamAdminNoRoles    = "No role yet"
	msgTeamAdminAddLabel   = "Address of the person to add:"
	msgTeamAdminAddUntil   = "End date (optional):"
	msgTeamAdminAdd        = "Add the member"
	msgTeamAdminRemove     = "Remove"
	msgTeamAdminGive       = "Give the role"
	msgTeamAdminTake       = "Take away"
	msgTeamAdminRetire     = "Retire this team"
	msgTeamAdminRetireAsk  = "Retiring %s removes every member and role in it, and its ID can never be used again."
	msgTeamAdminRetireYes  = "Retire the team"
	msgTeamAdminRetireKeep = "Keep the team"
	msgTeamAdminRetired    = "Retired teams:"
	msgTeamAdminLeftHead   = "App-wide grants have no effect here"
	msgTeamAdminLeftNote   = "%s uses teams, so these grants to the whole app have no effect. You can remove them."
	// The Apps page's and Home's attention line about those grants; the
	// line follows a link naming the app.
	msgTeamLeftLine       = " uses teams, so its grants to the whole app have no effect."
	msgTeamWaitLeftTitle  = "%s uses teams, so its grants to the whole app have no effect."
	msgTeamWaitLeftDetail = "You can remove those grants on the app's page."
)

// The app page's refusals of a team change. Each says that nothing
// has been changed, and why.
const (
	msgTeamBadID            = "The team has not been created, because its ID must start with a lower-case letter and use only lower-case letters, digits, - or _, up to 64 characters."
	msgTeamNoName           = "The team has not been created, because it needs a name of up to 80 characters."
	msgTeamIDUsed           = "The team has not been created, because %s has used the ID %s already."
	msgTeamNotTeam          = "%s does not use teams, so nothing has been changed."
	msgTeamNoSuch           = "Nothing has been changed, because that team does not exist or has been retired."
	msgTeamBadAddress       = "The member has not been added, because the address is not a complete email address."
	msgTeamBadDate          = "The member has not been added, because the end date is not a date."
	msgTeamPastDate         = "The member has not been added, because the end date has passed."
	msgTeamNotMember        = "The role has not been given, because that person is not a member of the team."
	msgTeamNoSuchRole       = "The role has not been given, because %s does not declare it."
	msgTeamBadAddressRemove = "The member has not been removed, because the address is not a complete email address."
	msgTeamNoSuchRoleTake   = "The role has not been removed, because %s does not declare it."
	msgTeamAppWideRole      = "%s uses teams, so a role in it can be given only to a member of a team. Nothing has been changed."
)

// The notices after a team change.
const (
	msgTeamNoticeCreated = "The team has been created."
	msgTeamNoticeRetired = "The team has been retired."
	msgTeamNoticeAdded   = "The member has been added."
	msgTeamNoticeRemoved = "The member has been removed."
	msgTeamNoticeGiven   = "The role has been given."
	msgTeamNoticeTaken   = "The role has been taken away."
)

// The emails to the other administrators, the audit's labels and words, and
// the access review's notice.
const (
	msgTeamChangeSubject = "Teams in %s have changed"
	msgTeamLineCreated   = "The team %s has been created."
	msgTeamLineRetired   = "The team %s has been retired."
	msgTeamLineAdded     = "%s has been added to the team %s."
	msgTeamLineAddedTill = "%s has been added to the team %s until %s."
	msgTeamLineRemoved   = "%s has been removed from the team %s."
	msgTeamLineGiven     = "%s has been given %s in the team %s."
	msgTeamLineTaken     = "%[2]s has had %[1]s taken away in the team %[3]s."
	msgTeamRoleIn        = "%s in the team %s"
	msgTeamAuditCreate   = "Team created"
	msgTeamAuditRetire   = "Team retired"
	msgTeamAuditAdd      = "Team member added"
	msgTeamAuditRemove   = "Team member removed"
	msgTeamAuditGive     = "Team role given"
	msgTeamAuditTake     = "Team role taken away"
)

func init() {
	adminNotices["team-created"] = msgTeamNoticeCreated
	adminNotices["team-retired"] = msgTeamNoticeRetired
	adminNotices["team-added"] = msgTeamNoticeAdded
	adminNotices["team-removed"] = msgTeamNoticeRemoved
	adminNotices["team-given"] = msgTeamNoticeGiven
	adminNotices["team-taken"] = msgTeamNoticeTaken
	adminActionLabels[store.AdminActionTeamCreate] = msgTeamAuditCreate
	adminActionLabels[store.AdminActionTeamRetire] = msgTeamAuditRetire
	adminActionLabels[store.AdminActionTeamMemberAdd] = msgTeamAuditAdd
	adminActionLabels[store.AdminActionTeamMemberRemove] = msgTeamAuditRemove
	adminActionLabels[store.AdminActionTeamRoleGive] = msgTeamAuditGive
	adminActionLabels[store.AdminActionTeamRoleTake] = msgTeamAuditTake
	// The audit rows written before the workspace was renamed the team keep
	// the actions they were stored with, so the audit page labels each as it
	// does its renamed action. Remove these with the other items of the
	// migration-cleanup in design-docs/proposals/admin-simplification.md.
	adminActionLabels["workspace_create"] = msgTeamAuditCreate
	adminActionLabels["workspace_retire"] = msgTeamAuditRetire
	adminActionLabels["workspace_member_add"] = msgTeamAuditAdd
	adminActionLabels["workspace_member_remove"] = msgTeamAuditRemove
	adminActionLabels["workspace_role_give"] = msgTeamAuditGive
	adminActionLabels["workspace_role_take"] = msgTeamAuditTake
}
