//go:build demo

// The demonstration build's end-user strings, kept here and nowhere else.
//
// PROVISIONAL: every string below awaits the owner's approval (drafted
// 8 December 2026, sent to the owner through lead-demo). None is final until
// the owner has approved it; this file must not be merged before then.

package server

const (
	// The persona sign-in page (/demo/start).
	msgDemoStartTitle  = "Sign in as %s"                                              // the persona's name
	msgDemoStartLabel  = "The club will email a sign-in code to %s at this address:"  // the persona's name
	msgDemoStartButton = "Send the code"                                              //
	msgDemoStartNote   = "The code will arrive in the club's inbox beside this page." //

	// The code page, in the demonstration build.
	msgDemoCodeLate  = "If the code has not arrived within a minute, you can send a new code."
	msgDemoCodeOther = "Choose another member"

	// The switch confirmation (/demo/start while signed in as another
	// member).
	msgDemoSwitchTitle = "Switch to %s"                                                                                                  // the new member
	msgDemoSwitchBody  = "You are signed in as %s. If you continue, %s will be signed out and the club will email a sign-in code to %s." // current, current, new
	msgDemoSwitchGo    = "Sign in as %s"                                                                                                 // the new member
	msgDemoSwitchStay  = "Stay signed in as %s"                                                                                          // the current member

	// Refusals.
	msgDemoHandoffGone      = "The Front desk's request to sign in has expired or has already been used. If you return to the Front desk and choose the member again, the Front desk will start a new sign-in."
	msgDemoVisitEnded       = "This visit has ended, so the club no longer has this member. If you return to the Front desk, you can start a new visit."
	msgDemoBackToFrontDesk  = "Return to the Front desk"
	msgDemoHandoffGoneTitle = "The sign-in has expired" // NEW, not in the first draft
	msgDemoVisitEndedTitle  = "This visit has ended"    // NEW, not in the first draft

	// The page a guard's sign-in link reaches in the demonstration build,
	// where no address is typed. NEW, not in the first draft.
	msgDemoLoginTitle = "Sign in from the Front desk"
	msgDemoLoginBody  = "The Front desk signs you in as one of the club's members. If you choose a member in your visit, the Front desk will start the sign-in."
)

// The frame script's message: a fixed title, never anything from the page.
const demoFrameTitle = "Signing in"
