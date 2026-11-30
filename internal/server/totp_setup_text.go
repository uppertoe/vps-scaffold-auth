// The wording of authenticator setup: the admin door, the Admin 2FA page,
// the emails and the start-up log. Drafts, awaiting the owner's approval.

package server

// The admin door, for an administrator with no authenticator. %s in
// msgSetupPendingNote is totpPendingTTL in words.
const (
	msgSetupTitle         = "Set up your authenticator"
	msgSetupSub           = "The admin pages need an authenticator app, which has not been set up for your account yet. Enter the setup code that another administrator created for you."
	msgSetupNoCode        = "If you do not have a setup code, another administrator can create one for you on the Admin 2FA page."
	msgSetupCodeLabel     = "Setup code"
	msgSetupContinue      = "Continue"
	msgSetupAddTitle      = "Add your account to your authenticator app"
	msgSetupAddSub        = "Scan the QR code with your authenticator app, or enter the setup key by hand. Then enter the 6-digit code that the app shows."
	msgSetupKeyLabel      = "Setup key"
	msgSetupPendingNote   = "The gateway saves your authenticator once you enter a code from it. The setup key on this page lasts %s."
	msgSetupConfirmLabel  = "Authenticator code"
	msgSetupConfirmButton = "Save the authenticator"
)

// Refusals at the admin door. %s is totpLockoutWindow in words.
const (
	msgSetupWrong         = "The setup code has not been accepted. A setup code works only for the address it was created for, and only for 24 hours."
	msgSetupLocked        = "Too many setup codes have been entered for this account. Wait %s, then enter the code again."
	msgSetupTooMany       = "Too many codes have been entered from this network. Wait a few minutes, then try again."
	msgSetupUnavailable   = "The gateway could not check the code just now. Try again in a moment."
	msgSetupPageExpired   = "The page had expired, so nothing has been saved. Enter the code again."
	msgSetupConfirmWrong  = "Your authenticator has not been saved, because the code did not match. Enter the code that the app shows now."
	msgSetupConfirmReused = "Your authenticator has not been saved, because that code has already been used. Wait for the app to show a new code, then enter it."
	msgSetupConfirmLocked = "Your authenticator has not been saved, because too many codes have been entered. Wait %s, then try again."
	msgSetupKeyExpired    = "Your authenticator has not been saved, because the setup key has expired. Enter the setup code again to start over."
	msgSetupCodeGone      = "Your authenticator has not been saved, because the setup code has been used or replaced. Another administrator can create a new setup code for you."
	msgSetupFailed        = "Your authenticator has not been saved, because the gateway could not save the authenticator. Try again in a moment."
)

// The Admin 2FA page. %s in msgTOTPCodeWaiting and msgTOTPNewCodeNote is a
// date and time; the first %s in msgTOTPNewCodeHeading and msgTOTPNewCodeNote
// is the administrator's address.
const (
	msgTOTPPageSubOn      = "The admin pages need a second step with an authenticator app. Each administrator sets up their own authenticator, using a setup code from another administrator."
	msgTOTPPageSubOff     = "Authenticators are not required at present, because TOTP_ENABLED is off. Administrators can still set up an authenticator in advance."
	msgTOTPOwnHeading     = "Your authenticator"
	msgTOTPOwnHas         = "You can replace your authenticator if you have a new phone, or if the old one may be in someone else's hands. Once the new authenticator is saved, your other sessions that have passed the admin step will end."
	msgTOTPOwnNone        = "Your account does not have an authenticator yet."
	msgTOTPOwnReplace     = "Set up a new authenticator"
	msgTOTPOwnSetUp       = "Set up an authenticator"
	msgTOTPOwnKeep        = "Keep the current authenticator"
	msgTOTPOwnCancel      = "Cancel"
	msgTOTPAdminsHeading  = "Administrators"
	msgTOTPColAdmin       = "Administrator"
	msgTOTPColAuth        = "Authenticator"
	msgTOTPColCode        = "Setup code"
	msgTOTPStatusSet      = "Set up"
	msgTOTPStatusNone     = "Not set up"
	msgTOTPCodeWaiting    = "Waiting until %s"
	msgTOTPCodeNone       = "None"
	msgTOTPCreateCode     = "Create a setup code"
	msgTOTPRemove         = "Remove"
	msgTOTPNewCodeHeading = "Setup code for %s"
	msgTOTPNewCodeNote    = "Give this code to %s in person or by phone, and never by email. The code works once, only for that address, until %s."
	msgTOTPNewCodeOnce    = "The gateway shows this code only once."
	msgTOTPCodeNotAdmin   = "The setup code has not been created, because that address is not one of the administrators in ADMIN_EMAILS."
	msgTOTPCodeHasOne     = "The setup code has not been created, because %s already has an authenticator. If the authenticator has been lost, remove it first."
	msgTOTPCodeSelf       = "The setup code has not been created, because a setup code is for another administrator. To set up your own authenticator, use the button under Your authenticator."
	msgTOTPOwnExpired     = "Your authenticator has not been saved, because the setup key has expired. Start again with the button under Your authenticator."
)

// Notices after an action on the Admin 2FA page.
const (
	msgTOTPNoticeSaved    = "Your authenticator has been saved."
	msgTOTPNoticeReplaced = "Your new authenticator has been saved, and your other sessions that had passed the admin step have ended."
	msgTOTPNoticeRemoved  = "The authenticator has been removed, and that administrator's sessions have ended."
)

// Emails to the other administrators, through msgChangeBody. %s is an
// address, then the setup code's expiry or the issuer's address.
const (
	msgTOTPCodeSubject      = "A setup code has been created for %s"
	msgTOTPCodeLine         = "A setup code for an authenticator was created for %s, lasting until %s."
	msgTOTPEnrolSubject     = "An authenticator has been set up for %s"
	msgTOTPEnrolLineCode    = "%s set up an authenticator with a setup code from %s."
	msgTOTPEnrolLineFirst   = "%s set up an authenticator with the first-administrator setup code (TOTP_SETUP_CODE)."
	msgTOTPEnrolLineOwn     = "%s set up an authenticator from the admin pages."
	msgTOTPReplaceSubject   = "An authenticator has been replaced for %s"
	msgTOTPReplaceLine      = "%s replaced their authenticator, and their other sessions that had passed the admin step ended."
	msgTOTPRemoveSubject    = "An authenticator has been removed for %s"
	msgTOTPRemoveLine       = "The authenticator for %s was removed, and their sessions ended."
	msgTOTPAuditFromCode    = "setup code from %s"
	msgTOTPAuditFromFirst   = "first-administrator setup code"
	msgTOTPAuditFromOwn     = "from the admin pages"
	msgTOTPAuditCodeExpires = "lasts until %s"
)

// The email to the administrator whose authenticator was set up. %s in
// msgTOTPMailFirst is the auth host, then the date and time.
const (
	msgTOTPMailSubject = "An authenticator has been set up for your account"
	msgTOTPMailFirst   = "An authenticator app was set up for your account at %s on %s."
	msgTOTPMailOK      = "If you set up this authenticator, there is nothing more to do."
	msgTOTPMailNotYou  = "If you did not set it up, contact another administrator at once, so that they can remove the authenticator and end your sessions."
	msgTOTPMailLink    = "Admin 2FA"
)

// The start-up log about TOTP_SETUP_CODE.
const (
	msgFirstCodeHonoured = "TOTP_SETUP_CODE is set and no administrator has an authenticator, so the gateway will accept it once at the admin door."
	msgFirstCodeHasOne   = "TOTP_SETUP_CODE is set, but an administrator already has an authenticator, so the gateway will not accept it. Remove TOTP_SETUP_CODE from the gateway's environment."
	msgFirstCodeSpent    = "TOTP_SETUP_CODE is set, but it has been used, so the gateway will not accept it again. Remove TOTP_SETUP_CODE from the gateway's environment."
)

// The access log's rows for a setup code entered at the admin door.
const (
	msgSetupAccessOK     = "Setup code accepted"
	msgSetupAccessWrong  = "Wrong setup code"
	msgSetupAccessLocked = "Too many wrong setup codes"
	msgSetupAccessHow    = "Setup code"
)

// Starting a new authenticator of your own on Admin 2FA, which needs fresh
// proof first (handleAdminTOTPOwn). %s in msgTOTPOwnCurrentLocked is
// totpLockoutWindow, and in msgTOTPOwnNotFresh passkeyFreshness, in words.
const (
	msgTOTPOwnCurrentLabel  = "Code from your current authenticator"
	msgTOTPOwnCurrentWrong  = "A new authenticator has not been started, because the code from your current authenticator did not match. Enter the code that the app shows now."
	msgTOTPOwnCurrentReused = "A new authenticator has not been started, because that code has already been used. Wait for the app to show a new code, then enter it."
	msgTOTPOwnCurrentLocked = "A new authenticator has not been started, because too many codes have been entered. Wait %s, then try again."
	msgTOTPOwnNotFresh      = "A new authenticator has not been started, because you signed in more than %s ago, or with a passkey. Sign out, sign in again with an emailed code, then set up the authenticator straight away."
)
