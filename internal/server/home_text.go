package server

// The strings of the Home page (admin_home.go), put to the owner for
// approval in the stage 3 pull request. Change them only with the owner's
// agreement.

// The header, the search and the task tiles.
const (
	msgHomeMorning   = "Morning, %s."
	msgHomeAfternoon = "Afternoon, %s."
	msgHomeEvening   = "Evening, %s."
	// msgHomeSearch labels the search box and is its placeholder: the
	// admin search's (search_text.go).
	msgHomeSearch       = msgSearchLabel
	msgHomeSearchButton = msgSearchButton

	msgTaskGive        = "Give access"
	msgTaskGiveDetail  = "Give a person, list or group a role in an app."
	msgTaskCheck       = "Check a person"
	msgTaskCheckDetail = "See what a person can reach, and why."
	msgTaskInvite      = "Invite someone"
	msgTaskInviteDtl   = "Invite someone from outside to one app."
	msgTaskCard        = "New card"
	msgTaskCardDetail  = "Make a break-glass card for a theatre or lab."
)

// The sections.
const (
	msgHomeWaiting = "Waiting on you"
	msgHomeNothing = "Nothing needs attention."
	msgHomeApps    = "Your apps"
	msgHomeAllApps = "All %d apps"
	msgHomeOneApp  = "All apps"
)

// "Waiting on you": a title, a detail and one button for each attention
// line. Each keeps the meaning of the line it replaces on the old Overview page.
const (
	// An app nobody can reach (closedAppLines).
	msgWaitClosedTitle  = "Nobody can reach %s."
	msgWaitClosedDetail = "Nobody holds the app's User role."
	// Leftover assignments (leftoverLines).
	msgWaitLeftoverTitle   = "%s has role assignments for roles its snippet no longer declares."
	msgWaitLeftoverDetail  = "You can remove the leftover assignments on the app's page."
	msgWaitCardRoleTitle   = "%s has role assignments for a role its snippet now keeps for cards."
	msgWaitCardRoleDetail  = "You can remove those assignments on the app's page."
	msgWaitRemovedTitle    = "No snippet declares the app %s any longer."
	msgWaitRemovedDetail   = "The gateway keeps the app's role assignments until you remove them."
	msgWaitOpenApp         = "Open the app"
	msgWaitUndeliveredTtl  = "The invitation to %s could not be delivered."
	msgWaitUndeliveredDtl  = "Check the address, then send the invitation again or withdraw it."
	msgWaitSendAgain       = "Send again"
	msgWaitInviteTitle     = "%s has not accepted the invitation to %s."
	msgWaitInviteDetail    = "The invitation expires on %s."
	msgWaitResend          = "Resend"
	msgWaitInvitesTitle    = "%s invitations have not been accepted after a week."
	msgWaitInvitesDetail   = "The invitations were sent to %s."
	msgWaitOpenInvitations = "Open invitations"
	// Cards (cardLines).
	msgWaitUntestedTitle  = "The card for %s has never been tested."
	msgWaitUntestedDetail = "Scan the card while you are signed in to confirm it works."
	msgWaitBusyTitle      = "The card for %s has been used %s times in the last 30 days."
	msgWaitBusyDetail     = "The card's page lists each use of the card."
	msgWaitOpenCard       = "Open the card"
	// App feeds (feedsWaitingLine): the title is the line itself.
	msgWaitFeedDetail  = "The feed starts once you approve it."
	msgWaitFeedsDetail = "The feeds start once you approve them."
	msgWaitReview      = "Review"
	// Groups.
	msgWaitUnusedTitle    = "No app uses the group %s."
	msgWaitUnusedDetail   = "If the group is left over from a removed app, you can delete it."
	msgWaitFeedTitle      = "The feed for %s needs attention."
	msgWaitFeedProbDetail = "The gateway has kept the group's members as they were."
	msgWaitIncludesTitle  = "The synced group %s still includes other groups."
	msgWaitIncludesDetail = "A synced group should admit only the people its feed lists."
	msgWaitOpenGroup      = "Open the group"
	// Administrators without two-factor sign-in.
	msgWaitTOTPTitle  = "%s has not set up two-factor sign-in."
	msgWaitTOTPDetail = "An administrator can create a setup code on the Admin 2FA page."
	msgWaitOpenTOTP   = "Open Admin 2FA"
)
