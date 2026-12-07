package server

// The access review's wording, every string in one place. Approved by the
// owner on 7 December 2026.

// actorAccessReview is the actor the audit log records for a removal the
// access review makes, shown in the Admin column of the Audit page.
const actorAccessReview = "access review"

// The notice to a person before an unused role is removed. The subject's %s
// are the app and the date of removal; the first sentence's are the app,
// the days without recorded use, the role and the date; the second's are
// the app; the button's is the app.
const (
	msgUnusedSubject = "Your access to %s will be removed on %s"
	msgUnusedFirst   = "We have no record of you using %s in the last %d days, so we will remove your %s role on %s."
	msgUnusedKeep    = "If you still need this access, open %s before that date and we will keep your role."
	msgUnusedAfter   = "If your access has been removed and you need it again, you can ask an administrator to give it to you."
	msgUnusedOpen    = "Open %s"
)

// The weekly summary to the administrators. The subject's %s is the last
// day of the week. The removed lead's %d is ACCESS_REVIEW_UNUSED in days.
// Each list row joins its cells with " · ": the removed and due rows are
// person, app, role (and, for a due row, the date of removal); a holders
// row is app, role, then the holders separated by commas.
const (
	msgSummarySubject     = "Access summary for the week to %s"
	msgSummaryRemovedLead = "The gateway removed these roles this week, because the people who held them had not used the app for %d days:"
	msgSummaryRemovedNone = "The gateway removed no unused roles this week."
	msgSummaryDueLead     = "These roles will be removed on the date shown unless the person uses the app before then:"
	msgSummaryDueNone     = "No roles are due for removal."
	msgSummaryOff         = "The gateway does not remove unused roles, because ACCESS_REVIEW_UNUSED is off."
	msgSummaryHoldersLead = "These people and groups hold each app's roles:"
	msgSummaryHoldersNone = "Nobody holds a role in any app."
	msgSummaryOpen        = "Open the Apps page"
	msgSummaryCellJoin    = " · "
	msgSummaryHoldersJoin = ", "
)

// The summary's cut lists, approved by the owner on 7 December 2026. A list
// cut at summaryRows rows ends with msgSummaryMoreRows (the due and holders
// sections) or msgSummaryMoreRemoved (the removed section); each %d is the
// rows left out. A holders row cut at summaryHolders holders ends, after the
// last name and a comma, with msgSummaryMoreHolders; its %d is the holders
// left out.
const (
	msgSummaryMoreRows    = "The summary leaves out %d more. The Apps page lists every role and who holds it."
	msgSummaryMoreRemoved = "The summary leaves out %d more. The Audit page lists every removal."
	msgSummaryMoreHolders = "and %d more"
)

// PLACEHOLDER WORDING, NOT YET APPROVED (proposed 7 December 2026; the
// coordinator will confirm the final text). The Give access check step's
// headline when the person already holds the role as given but the access
// review is due to remove it, so saving keeps it. Its %s are the person,
// the role, the app, the date of removal, the person, the app and the
// person.
const msgSumPersonDue = "%s's %s role in %s is due to be removed on %s, because %s has not used %s. If you save, %s keeps the role."
