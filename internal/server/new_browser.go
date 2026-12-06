// The new-browser notice (ASVS V6.3.5): a person is emailed when a browser
// that has not signed in with their address before does so.

package server

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
)

// The owner's approved wording for the new-browser notice.
const (
	msgNewBrowserSubject   = "A new browser has signed in to your account"
	msgNewBrowserFirst     = "A new browser signed in to your account at %s on %s"
	msgNewBrowserOn        = ", on %s"
	msgNewBrowserByCode    = ", with a code sent to this address."
	msgNewBrowserByPasskey = ", with a passkey."
	msgNewBrowserOK        = "If you signed in, there is nothing more to do."
	msgNewBrowserNotYou    = "If you did not sign in, open Your sessions, sign out on every other device, then contact an administrator for assistance."
)

// notifyNewBrowser emails a person that a browser without a seen-browser
// entry for their address (seenBrowser) has just signed in with it. The
// caller decides that on the request, before rememberSeenBrowser, and passes
// only the bounded device summary of the User-Agent. Everything else happens
// on the notice's own goroutine, through the notice slots, so the sign-in
// never waits for it and is never failed by it:
//
//   - an address with no successful sign-in before this one (auth_events,
//     to the second) is not emailed: its first sign-in is not news;
//   - the day's notice for the address is then recorded in the database, and
//     a second sign-in from a new browser on the same day (in the display
//     time zone) sends nothing, even after a restart;
//   - a notice the relay refuses is forgotten, so a later sign-in that day can
//     send it.
//
// The day is recorded only after a successful sign-in of that very address,
// so nobody can spend another address's notice without signing in as them,
// and that sign-in is itself the day's notice.
func (s *Server) notifyNewBrowser(addr, device string, passkey bool, now time.Time) {
	day := s.codeDay(now)
	// The store and the sender for the notice's own reads, writes and send
	// are taken here, on the request, as the clock is. Building the email
	// reads the branding as the code email does (publicBrandingAt), through
	// its cache, which reads s.store on a miss.
	st, sender := s.store, s.sender
	s.sendNotice("new browser notice to "+addr, func(ctx context.Context) error {
		earlier, err := st.HasLoginBefore(ctx, addr, now)
		if err != nil || !earlier {
			return err
		}
		first, err := st.MarkNewBrowserNotice(ctx, addr, day)
		if err != nil || !first {
			return err
		}
		if err := sender.Send(ctx, s.newBrowserEmail(addr, device, passkey, now)); err != nil {
			if uerr := st.UnmarkNewBrowserNotice(context.Background(), addr, day); uerr != nil {
				slog.Error("forget the new browser notice", "email", logValue(addr), "err", logErr(uerr))
			}
			return err
		}
		return nil
	})
}

// newBrowserEmail is the notice. Its first line reads "A new browser signed
// in to your account at <host> on <date> at <time>[, on <device>], with a
// code sent to this address." or "…, with a passkey.". It reads no clock;
// the branding comes through publicBrandingAt's cache.
func (s *Server) newBrowserEmail(to, device string, passkey bool, now time.Time) email.Message {
	first := fmt.Sprintf(msgNewBrowserFirst, s.relyingParty().ID, s.noticeStamp(now))
	if device != "" {
		first += fmt.Sprintf(msgNewBrowserOn, device)
	}
	if passkey {
		first += msgNewBrowserByPasskey
	} else {
		first += msgNewBrowserByCode
	}
	return s.personalNotice(to, msgNewBrowserSubject, first, msgNewBrowserOK, msgNewBrowserNotYou, msgOwnTitle, s.cfg.PublicURL+ownSessionsPath, now)
}
