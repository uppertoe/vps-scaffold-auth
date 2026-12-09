package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// A guest deletes their own account from Your sessions. The gateway keeps no
// guest record: a guest is a session of kind guest, and everything else is
// keyed by the address. Deleting the account ends every session of the
// address and, under the same lock, removes its passkeys, its live code and
// its memberships of lists kept by hand. The sign-in log, the access log, the
// wrong-code counters, the session cutoff and memberships a feed keeps are
// kept (the design is .claude/roles-ref/designs/guest-deletion.md).
//
// Only a guest may delete their account: a staff, member, administrator or
// card session never has the link and is refused by the post. The post needs
// a same-origin form with a valid token, and runs only while the guest's own
// session is still live under the lock, so a second tab or a second press
// deletes nothing more. Both the page and the post need a recent sign-in
// (recentSignIn); without one, they send the guest to sign in again, which
// returns to the page.

const accountDeletePath = "/account/delete"

// The strings the owner approved on 6 December 2026. Change them only with
// the owner's agreement. Cancel is the Sessions page's (msgSessCancel).
const (
	msgDelLink    = "Delete your account"
	msgDelTitle   = "Delete your account"
	msgDelFirst   = "Deleting your account signs you out on every device, removes your passkeys and takes you off every list you were added to."
	msgDelSecond  = "We keep the record of your sign-ins for a year, for security, and then delete it."
	msgDelThird   = "You can sign in again later with the same address, as a new guest."
	msgDelButton  = "Delete my account"
	msgDelDone    = "We have deleted your account and signed you out on every device."
	msgDelExpired = "This page had expired, so we have not deleted your account. Open Your sessions and try again."
	msgDelSubject = "We have deleted your account"
	msgDelNotice  = "We have deleted your account at %s and signed you out on every device."
	msgDelAgain   = "If you did not ask for this, you can sign in again with this address at any time."
	msgDelAccess  = "Deleted their guest account"
)

// accountDeleteView is the confirmation page.
type accountDeleteView struct {
	First, Second, Third, Button, Cancel, CancelHref string
}

// errNotAGuest refuses a deletion whose session or address is not a guest's,
// or whose address cannot be shown not to be staff, an administrator or a
// member because a read failed.
var errNotAGuest = errors.New("not a guest whose account may be deleted")

// onlyAGuest reports whether email is now neither staff, an administrator
// nor a member, failing closed: it is false whenever the role data or the
// address's lists cannot be read, or the role data is older than the cache
// allows. Such an address keeps a guest session until it signs in again, and
// its account is not a guest's to delete.
func (s *Server) onlyAGuest(ctx context.Context, email string) bool {
	st, fresh := s.roleDataFresh(ctx)
	if !fresh {
		return false
	}
	if role, ok := s.knownRoleChecked(ctx, email); !ok || role != authz.RoleDeny {
		return false
	}
	lists, err := s.store.GroupsForEmail(ctx, email)
	if err != nil {
		slog.Error("delete account: reading the groups", "email", logValue(email), "err", logErr(err))
		return false
	}
	set := make(map[string]bool, len(lists))
	for _, l := range lists {
		if !st.staffOnly[normalizeGroupName(l)] {
			set[l] = true
		}
	}
	return !st.invited[email] && !roles.MaySignIn(s.appRoles, email, set, st.assignments, s.roleEnv(st)) &&
		!st.team.MaySignIn(s.appRoles, email, s.now())
}

// guestSession reads the request's session if it is a guest's who may delete
// their account: a session of kind guest, which guests may still hold
// (passkeySession), for an address that is only a guest's (onlyAGuest).
// deleteGuestAccount makes each check again under the lock.
func (s *Server) guestSession(r *http.Request) (*session.Identity, bool) {
	id, role, ok := s.passkeySession(r)
	if !ok || role != authz.RoleGuest || id.Kind != session.KindGuest || !s.onlyAGuest(r.Context(), id.Email) {
		return nil, false
	}
	return id, true
}

// handleAccountDeletePage draws the confirmation. It changes nothing.
func (s *Server) handleAccountDeletePage(w http.ResponseWriter, r *http.Request) {
	id, ok := s.guestSession(r)
	if !ok {
		http.Redirect(w, r, ownSessionsPath, http.StatusFound)
		return
	}
	if !s.recentSignIn(id) {
		http.Redirect(w, r, s.reauthURL(accountDeletePath, whyDelete), http.StatusFound)
		return
	}
	csrf, err := s.sessions.EnsureCSRF(w, r, csrfTTL, s.now())
	if err != nil {
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
		return
	}
	s.render(w, http.StatusOK, "account_delete", pageData{Title: msgDelTitle, CSRF: csrf, AccountDelete: &accountDeleteView{
		First: msgDelFirst, Second: msgDelSecond, Third: msgDelThird,
		Button: msgDelButton, Cancel: msgSessCancel, CancelHref: ownSessionsPath,
	}})
}

// handleAccountDelete deletes the guest's account.
func (s *Server) handleAccountDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireSameOrigin(w, r) {
		return
	}
	now := s.now()
	if !s.sessions.VerifyCSRF(r, r.PostFormValue("csrf"), now) {
		s.render(w, http.StatusForbidden, "message", pageData{Title: "Please try again", Message: msgDelExpired, LinkHref: ownSessionsPath, LinkText: msgOwnTitle})
		return
	}
	id, ok := s.guestSession(r)
	if !ok {
		http.Redirect(w, r, ownSessionsPath, http.StatusFound)
		return
	}
	if !s.recentSignIn(id) {
		http.Redirect(w, r, s.reauthURL(accountDeletePath, whyDelete), http.StatusSeeOther)
		return
	}
	gone, mineLive, err := s.deleteGuestAccount(r.Context(), id, now)
	switch {
	case errors.Is(err, errNotAGuest):
		http.Redirect(w, r, ownSessionsPath, http.StatusFound)
		return
	case err != nil:
		slog.Error("delete the guest account: the passkeys, the live code and the memberships of lists kept by hand were to be removed in one transaction, and none was removed", "email", logValue(id.Email), "err", logErr(err))
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
		return
	case !mineLive:
		// The session ended between the page and the press: deleted from
		// another tab, signed out, or ended by an administrator. Nothing is
		// deleted, and the browser keeps what it has.
		s.render(w, http.StatusConflict, "message", pageData{Title: "Please try again", Message: msgDelExpired, LinkHref: ownSessionsPath, LinkText: msgOwnTitle})
		return
	}
	if len(gone.Lists) > 0 {
		s.markGroupsChanged(now)
	}
	s.recordAuth(r, id.Email, store.AuthEventAccountDelete, store.AuthOutcomeOK)
	slog.Info("guest account deleted", "email", logValue(id.Email), "passkeys_removed", len(gone.Passkeys), "lists_left", logList(gone.Lists))
	msg := s.accountDeletedEmail(id.Email, now)
	s.sendNotice("account deleted notice to "+id.Email, func(ctx context.Context) error { return s.sender.Send(ctx, msg) })
	s.sessions.ClearSession(w)
	s.sessions.MarkSignedOut(w, now)
	s.clearNotice(w)
	data := pageData{Title: msgDelTitle, Message: msgDelDone}
	if len(gone.Passkeys) > 0 && s.cfg.PasskeysEnabled {
		// The account's passkeys were removed on this device: the page asks
		// the browser to forget them, as removing one passkey does.
		s.forgetPasskeysHere(w, r, gone.Passkeys)
		ids := make([]string, len(gone.Passkeys))
		for i, c := range gone.Passkeys {
			ids[i] = b64(c)
		}
		data.PasskeyScript = true
		data.Passkey = &passkeyPage{RPID: s.relyingParty().ID, Gone: strings.Join(ids, ",")}
	}
	s.render(w, http.StatusOK, "message", data)
}

// deleteGuestAccount ends every session of the guest's address and then, in
// one store transaction, removes its passkeys, its live code and its
// memberships of lists kept by hand, all under the lock a sign-in takes to
// start a session or add a passkey. It acts only while the guest's own
// session is still live and still a guest's for the same address, and while
// the address is only a guest's, each checked under the lock; otherwise it
// deletes nothing, and mineLive is false or err is errNotAGuest. The
// address's cutoff is written first and kept (revokeLocked), and refuses a
// sign-in already under way (signInEnded). If ending the sessions fails,
// nothing is removed; if the transaction fails, the sessions have ended but
// nothing is removed.
func (s *Server) deleteGuestAccount(ctx context.Context, id *session.Identity, now time.Time) (gone store.GuestDeletion, mineLive bool, err error) {
	if id == nil || id.Kind != session.KindGuest {
		return gone, false, errNotAGuest
	}
	l := s.live
	l.write.Lock()
	defer l.write.Unlock()
	l.mu.RLock()
	mine := l.byID[id.SID]
	live := mine != nil
	match := live && mine.Kind == session.KindGuest && mine.Email == id.Email
	l.mu.RUnlock()
	if !live {
		return gone, false, nil
	}
	if !match || !s.onlyAGuest(ctx, id.Email) {
		return gone, true, errNotAGuest
	}
	err = s.revokeLocked(ctx, []string{id.Email}, sessionsForKey(id.Email), now, func() error {
		// A feed owns its list's members and would add the person back at
		// its next run. feedFor reads memory only, as the transaction needs.
		var err error
		gone, err = s.store.DeleteGuestAccount(ctx, id.Email, func(g string) bool {
			_, fed := s.feedFor(g)
			return fed
		})
		return err
	})
	return gone, true, err
}

// accountDeletedEmail tells the address that its account has been deleted.
func (s *Server) accountDeletedEmail(to string, now time.Time) email.Message {
	return s.personalNotice(to, msgDelSubject, fmt.Sprintf(msgDelNotice, s.relyingParty().ID), msgDelAgain, "", "", "", now)
}
