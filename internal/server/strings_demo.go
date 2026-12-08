//go:build demo

// The demonstration build's end-user strings, kept here and nowhere else.
// The owner approved every string below as written on 8 December 2026
// (relayed by the Interlock owner session), including the in-frame /login
// page as the destination of "Choose another member" and "Return to the
// Front desk".

package server

const (
	// The persona sign-in page (/demo/start).
	msgDemoStartTitle  = "Sign in as %s"                                                // the persona's name
	msgDemoStartLabel  = "The club will email a sign-in code to %s at this address:"    // the persona's name
	msgDemoStartButton = "Send the code"                                                //
	msgDemoStartNote   = "The code will be shown in the club's inbox beside this page." //

	// The code page, in the demonstration build.
	msgDemoCodeLate  = "If the code has not arrived within a minute, you can send a new code."
	msgDemoCodeOther = "Choose another member"

	// The switch confirmation (/demo/start while signed in as another
	// member).
	msgDemoSwitchTitle = "Switch to %s"                                                                                                  // the new member
	msgDemoSwitchBody  = "You are signed in as %s. If you continue, %s will be signed out and the club will email a sign-in code to %s." // current, current, new
	msgDemoSwitchGo    = "Sign in as %s"                                                                                                 // the new member
	msgDemoSwitchStay  = "Stay signed in as %s"                                                                                          // the current member

	// The refusals, their titles and their link.
	msgDemoHandoffGone      = "This sign-in request has expired or has already been used. If you return to the Front desk and choose the member again, the Front desk will start a new sign-in."
	msgDemoVisitEnded       = "This visit has ended, and its members have been removed. If you return to the Front desk, you can start a new visit."
	msgDemoBackToFrontDesk  = "Return to the Front desk"
	msgDemoHandoffGoneTitle = "This sign-in request can no longer be used"
	msgDemoVisitEndedTitle  = "This visit has ended"

	// The page a guard's sign-in link reaches in the demonstration build,
	// where no address is typed.
	msgDemoLoginTitle = "Sign in from the Front desk"
	msgDemoLoginBody  = "If you choose a member at the Front desk, the Front desk will sign you in as that member."
)

// The frame script's message: a fixed title, never anything from the page.
const demoFrameTitle = "Sign in"
