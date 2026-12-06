package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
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
// deletes nothing more.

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

// deletableGuest reports whether the session is a guest's whose address may
// be deleted as a guest's: the session is of kind guest, guests may still
// sign in (renewalRole, through passkeySession), and the address is not now
// staff, an administrator or a member. Such an address keeps a guest session
// until it signs in again, and its account is not a guest's to delete.
func (s *Server) deletableGuest(ctx context.Context, id *session.Identity) bool {
	return id != nil && id.Kind == session.KindGuest && s.currentRole(ctx, id.Email) == authz.RoleDeny
}

// guestSession reads the request's session if it is a guest's who may delete
// their account.
func (s *Server) guestSession(r *http.Request) (*session.Identity, bool) {
	id, role, ok := s.passkeySession(r)
	if !ok || role != authz.RoleGuest || !s.deletableGuest(r.Context(), id) {
		return nil, false
	}
	return id, true
}

// handleAccountDeletePage draws the confirmation. It changes nothing.
func (s *Server) handleAccountDeletePage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.guestSession(r); !ok {
		http.Redirect(w, r, ownSessionsPath, http.StatusFound)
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
	id, ok := s.guestSession(r)
	if !ok {
		http.Redirect(w, r, ownSessionsPath, http.StatusFound)
		return
	}
	now := s.now()
	if !s.sessions.VerifyCSRF(r, r.PostFormValue("csrf"), now) {
		s.render(w, http.StatusForbidden, "message", pageData{Title: "Please try again", Message: msgDelExpired, LinkHref: ownSessionsPath, LinkText: msgOwnTitle})
		return
	}
	passkeys, lists, mineLive, err := s.deleteGuestAccount(r.Context(), id, now)
	if err != nil {
		log.Printf("delete the guest account of %s: %v", id.Email, err)
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
		return
	}
	if !mineLive {
		// Deleted already, from another tab or by a second press.
		s.sessions.ClearSession(w)
		http.Redirect(w, r, s.loginURL(s.cfg.PublicURL+ownSessionsPath), http.StatusFound)
		return
	}
	if len(lists) > 0 {
		s.markGroupsChanged(now)
	}
	s.recordAuth(r, id.Email, store.AuthEventAccountDelete, store.AuthOutcomeOK)
	log.Printf("guest account deleted: %s, %d passkeys removed, lists left: %v", id.Email, passkeys, lists)
	msg := s.accountDeletedEmail(id.Email, now)
	s.sendNotice("account deleted notice to "+id.Email, func(ctx context.Context) error { return s.sender.Send(ctx, msg) })
	s.sessions.ClearSession(w)
	s.sessions.MarkSignedOut(w, now)
	s.clearNotice(w)
	s.render(w, http.StatusOK, "message", pageData{Title: msgDelTitle, Message: msgDelDone})
}

// deleteGuestAccount ends every session of the guest's address and removes
// its passkeys, its live code and its memberships of lists kept by hand, all
// under the lock a sign-in takes to start a session, and only while the
// guest's own session is still live. The address's cutoff is written first
// and kept (revokeLocked). If ending the sessions fails, nothing is removed.
func (s *Server) deleteGuestAccount(ctx context.Context, id *session.Identity, now time.Time) (passkeys int, lists []string, mineLive bool, err error) {
	l := s.live
	l.write.Lock()
	defer l.write.Unlock()
	l.mu.RLock()
	mine := l.byID[id.SID]
	mineLive = mine != nil && mine.Kind == session.KindGuest && mine.Email == id.Email
	l.mu.RUnlock()
	if !mineLive {
		return 0, nil, false, nil
	}
	err = s.revokeLocked(ctx, []string{id.Email}, sessionsForKey(id.Email), now, func() error {
		var err error
		if passkeys, err = s.store.DeletePasskeys(ctx, id.Email); err != nil {
			return err
		}
		if err := s.store.DeleteCode(ctx, id.Email); err != nil {
			return err
		}
		groups, err := s.store.GroupMembershipsOf(ctx, id.Email)
		if err != nil {
			return err
		}
		for _, g := range groups {
			// A feed owns its list's members and would add the person
			// back at its next run.
			if _, fed := s.feedFor(g); fed {
				continue
			}
			if err := s.store.RemoveGroupMember(ctx, g, id.Email); err != nil {
				return err
			}
			lists = append(lists, g)
		}
		return nil
	})
	return passkeys, lists, true, err
}

// accountDeletedEmail tells the address that its account has been deleted.
func (s *Server) accountDeletedEmail(to string, now time.Time) email.Message {
	return s.personalNotice(to, msgDelSubject, fmt.Sprintf(msgDelNotice, s.relyingParty().ID), msgDelAgain, "", "", "", now)
}
