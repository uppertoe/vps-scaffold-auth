// Fresh authentication for ending sessions (ASVS V7.5.2).

package server

import (
	"net/http"

	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// Ending another of one's own sessions, signing out on every other device,
// signing out on every device and a guest deleting their account each need a
// recent sign-in: within passkeyFreshness, the window adding a passkey uses.
// A session whose sign-in is older is sent to sign in again, with an emailed
// code or a passkey, and the sign-in returns it to the page it came from to
// finish. Signing out on every device without one still signs out this
// browser, as ordinary sign-out does, before the sign-in page, so a shared
// computer is never left signed in behind it. Ordinary sign-out, of this
// browser only, needs nothing more.
//
// The sign-in time is the session row's (store.Session.SignedIn), which only
// a sign-in sets: renewal, the admin step and the new token that signing out
// on every other device gives keep it. The browser holds only a random token,
// so nothing it sends can make a session fresher. Unlike adding a passkey, a
// passkey sign-in counts, since ending sessions creates no new way in; and an
// administrator's admin step within the window counts, since the
// authenticator code or admin passkey is itself an authentication.
//
// A break-glass card's session never reaches these actions: it has no Your
// sessions (ownSession), and signing out on every device is neither offered
// to nor acted on for a card (handleLogout).

// recentSignIn reports whether the session signed in, or passed the admin
// second step, within passkeyFreshness. A time later than now is left over
// from a clock that ran ahead and has since been stepped back, as for the
// cutoffs (loadSessions), and is not recent.
func (s *Server) recentSignIn(id *session.Identity) bool {
	now := s.now().Unix()
	within := func(at int64) bool {
		return at > 1 && at <= now && now-at <= int64(passkeyFreshness.Seconds())
	}
	return within(id.Auth) || (id.Kind == "" && id.TOTP && within(id.Step))
}

// reauthURL is the sign-in page, returning to path on the gateway once the
// person has signed in again.
func (s *Server) reauthURL(path string) string {
	return s.loginURL(s.cfg.PublicURL + path)
}

// guestSigningInAgain reports whether a sign-in of email towards one of the
// gateway's own pages, or towards none, comes from a browser that holds a live
// guest session of that address, while some app still gives guests a role.
//
// Such a sign-in is otherwise decided as one to DEFAULT_REDIRECT
// (isOpenHost), and where that host is closed to guests the guest would be
// sent no code and could not sign in again to end a session or add a
// passkey. Answering it as open gives nothing new: the browser already
// holds that guest's session, and the sign-in makes the same guest session
// again. A browser without one is decided exactly as before.
func (s *Server) guestSigningInAgain(r *http.Request, rd, email string) bool {
	if host := s.destinationHost(rd); host != "" && host != s.authHost() {
		return false
	}
	id, ok := s.readSession(r, s.now())
	return ok && id.Kind == session.KindGuest && email != "" && id.Email == email && s.guestsAnywhere(r.Context())
}

// openForSignIn is whether a sign-in of email towards rd may make a guest:
// rd is on a host open to guests, or the browser's own guest is signing in
// again (guestSigningInAgain).
func (s *Server) openForSignIn(r *http.Request, rd, email string) bool {
	return s.isOpenHost(r.Context(), rd) || s.guestSigningInAgain(r, rd, email)
}

// fillSignInAgain fills the sign-in page of a person sent to sign in again on
// the way to one of the gateway's own pages, in a browser that holds their
// live session: their address, and "Keep me signed in" when the session was
// kept, so the new session is as long as the one it replaces. A guest's page
// suggests no staff domain. A card's session, a sign-in towards an app and a
// direct visit are left as they were.
func (s *Server) fillSignInAgain(r *http.Request, d *pageData) {
	if d.Redirect == "" || s.destinationHost(d.Redirect) != s.authHost() {
		return
	}
	id, ok := s.readSession(r, s.now())
	if !ok || id.Kind == session.KindBreakGlass {
		return
	}
	d.Email = id.Email
	d.Remember = id.Kind != session.KindGuest && s.sessions.SessionTTL(id) > s.cfg.SessionTTL
	d.GuestAgain = id.Kind == session.KindGuest
}
