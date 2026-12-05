package server

// The strings of the guided Give access flow (admin_give.go), put to the
// owner for approval in the stage 5 pull request. None has been approved
// yet; each is kept here, once, so the wording can be changed in one place.

// The header and the stepper. msgGiveStepOf is the stepper on a phone:
// the step shown and the number of steps.
const (
	msgGiveTitle      = "Give access"
	msgGiveClose      = "Close"
	msgGiveStepsLabel = "Steps"
	msgGiveStepOf     = "Step %d of %d"
	msgGiveStepWho    = "Who"
	msgGiveStepApp    = "App and role"
	msgGiveStepLong   = "How long"
	msgGiveStepCheck  = "Check"
	msgGiveStepDone   = "done"
	msgGiveChange     = "Change"
	msgGiveNext       = "Next"
	msgGiveNextLong   = "Next: how long"
	msgGiveNextCheck  = "Next: check"
	msgGiveBack       = "Back"
)

// Step 1: who will have access. Each choice is a card with its own form.
const (
	msgGiveWhoHead      = "Choose who will have access"
	msgGivePerson       = "A person"
	msgGivePersonDetail = "The role is given to one email address, and it can have an end date."
	msgGivePersonLabel  = "Email address"
	msgGiveList         = "A list"
	msgGiveListDetail   = "The role is given to everyone on the list, including anyone added later."
	msgGiveListLabel    = "List"
	msgGiveListChoose   = "Choose a list"
	msgGiveNoLists      = "No list has been created yet."
	msgGiveDomain       = "Everyone at a domain"
	msgGiveDomainDetail = "The role is given to everyone with an address at the group's domains."
	msgGiveDomainLabel  = "Organisation"
	msgGiveDomainChoose = "Choose an organisation"
	msgGiveNoDomains    = "No organisation has been created yet."
)

// The card that shows who was chosen, on the later steps. %s in
// msgGiveWhoPersonTier is "staff", "a member" or "a guest".
const (
	msgGiveWhoPersonTier = "This person signs in as %s."
	msgGiveWhoList       = "A list of %d %s, %s."
	msgGiveWhoDomain     = "An organisation for everyone at %s."
	msgGiveWhoDomainNone = "An organisation with no domains yet."
)

// Step 2: the app and the role. msgGiveUserAll and msgGiveUserExcept are the
// User role's description, from the manifest's paths; every other role is
// shown by its label alone.
const (
	msgGiveAppHead     = "Choose the app and the role"
	msgGiveAppsLabel   = "Apps"
	msgGiveChooseApp   = "Choose an app to see its roles."
	msgGiveRolesIn     = "Role in %s"
	msgGiveUserAll     = "People with this role can open %s."
	msgGiveUserExcept  = "People with this role can open %s, apart from the parts kept for %s."
	msgGiveNoRoles     = "No role in %s can be given to %s."
	msgGiveHeldAlready = "%s already has this role."
	// msgGiveListOutsiders refuses a role other than User for a list kept by
	// hand that has people who are not staff on it: the role would make the
	// list staff only.
	msgGiveListOutsiders = "This role would make %s staff only, but some people on the list are not staff. Remove them from the list before giving this role."
	msgGivePickRole      = "Choose a role to see what will change."
)

// The counts on a role's card and under "What will change".
const (
	msgGiveAlreadyOne    = "The one person on the list already has this access."
	msgGiveAlreadyBoth   = "Both people already have this access."
	msgGiveAlreadyAll    = "All %d people already have this access."
	msgGiveAlreadySome1  = "1 of the %d people already has this access."
	msgGiveAlreadySome   = "%d of the %d people already have this access."
	msgGiveAlreadyPerson = "%s already has this access."
)

// Step 3: how long, for a person only.
const (
	msgGiveLongHead     = "Choose how long the role lasts"
	msgGiveNoEnd        = "No end date"
	msgGiveNoEndDetail  = "The role lasts until an administrator removes it."
	msgGiveUntil        = "Until a date"
	msgGiveUntilDetail  = "The role ends after the last day you choose."
	msgGiveUntilLabel   = "Last day"
	msgGiveFactWho      = "Who"
	msgGiveFactApp      = "App"
	msgGiveFactRole     = "Role"
	msgGiveFactLastDay  = "Last day"
	msgGiveCheckHead    = "Check the change"
	msgGiveSave         = "Save the change"
	msgGiveSaveNote     = "When you save, the gateway emails the other administrators and records the change in the admin log."
	msgGiveWhatChanges  = "What will change"
	msgGiveWarningsHead = "Before you save"
)

// "What will change": the headline, one for each kind of who.
const (
	msgSumPerson        = "%s will have the %s role in %s."
	msgSumPersonUntil   = "%s will have the %s role in %s until %s."
	msgSumPersonNewEnd  = "%s already has the %s role in %s. Saving changes the last day to %s."
	msgSumPersonDropEnd = "%s already has the %s role in %s. Saving removes the end date."
	msgSumPersonSame    = "%s already has the %s role in %s until %s, so there is nothing to save."
	msgSumPersonSameAny = "%s already has the %s role in %s with no end date, so there is nothing to save."
	msgSumListOne       = "The one person on %s will have the %s role in %s."
	msgSumList          = "The %d people on %s will have the %s role in %s."
	msgSumListSome      = "%d of the %d people on %s will have the %s role in %s."
	msgSumListEmpty     = "Nobody is on %s yet, so nobody will have the %s role in %s until someone is added."
	msgSumDomain        = "Everyone at %s will have the %s role in %s."
	msgSumDomainNone    = "%s has no domains yet, so nobody will have the %s role in %s until a domain is added."
)

// "What will change": the facts under the headline.
const (
	msgSumListStaffOnly = "%s is staff only, so only the staff on it will have the role."
	msgSumLaterList     = "Anyone added to %s later will have the role too."
	msgSumLaterFeed     = "Anyone the feed adds to %s later will have the role too."
	msgSumDomainAll     = "This includes everyone at %s who has not signed in yet."
)

// The warnings on the Check step, beside the ones the app page's review
// shows (reviewWarnings).
const (
	msgWarnListOtherApps   = "%s also gives access to %s, so anyone added to the list will have that access too."
	msgWarnDomainOtherApps = "%s also gives access to %s, so a domain added to the group gives that access too."
	msgWarnStaffOnlyNew    = "%s will become staff only, so the gateway will not add anyone who is not staff to it."
	msgWarnFeedOutsiders   = "%s will become staff only, so the gateway will no longer count the people on it who are not staff as its members, in any app."
	msgWarnPersonOutsider  = "%s is not staff, so they will sign in as a member."
	msgWarnDomainStaff     = "Everyone at %s will count as staff once this is saved."
)

// Refusals: a step's choice that cannot be used, and a Save that has not
// been made. msgGiveNoSuchRole and msgGiveNoSuchHolder are also giveRefusal's
// answers, which the app page drops without showing.
const (
	msgGiveNotAddress   = "Enter a full email address, such as name@example.org."
	msgGiveNoSuchHolder = "The group chosen no longer exists. Choose another group."
	msgGiveNoSuchApp    = "That app is no longer set up on the gateway. Choose another app."
	msgGiveNoSuchRole   = "The app does not declare that role. Choose another role."
	msgGiveBadDate      = "Enter the last day as a day, month and year."
	msgGivePastDate     = "The day chosen has passed. Choose a later day."
	msgGiveNoDate       = "Choose a last day, or choose No end date."
	msgGiveGroupNoEnd   = "A list or an organisation keeps a role until it is removed, so it cannot have an end date."
	msgGiveNotSaved     = "The change has not been saved."
	msgGiveStale        = "The change has not been saved, because the group has been changed or deleted. Choose who will have access again."
)
