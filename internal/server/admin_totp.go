// The Admin 2FA page: setup codes for other administrators, your own
// authenticator, and removing one. See totp_setup.go for the design.

package server

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/otp"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
	"github.com/uppertoe/vps-scaffold-auth/internal/totp"
)

// totpPageView is the Admin 2FA page.
type totpPageView struct {
	Sub string
	// Your authenticator: whether you have one, the line about it, and the
	// button that starts a new one.
	OwnHeading string
	OwnHas     bool
	OwnText    string
	OwnButton  string
	// OwnCodeLabel labels the code from the current authenticator, asked
	// for before a new one is started.
	OwnCodeLabel string
	// Pending is your new authenticator, waiting for its first code.
	Pending *totpPendingView
	// The administrators and their setup codes.
	AdminsHeading string
	ColAdmin      string
	ColAuth       string
	ColCode       string
	StatusSet     string
	StatusNone    string
	CodeNone      string
	CreateCode    string
	Remove        string
	// NewCode is a setup code just created, shown once.
	NewCode *totpNewCodeView
}

// totpPendingView is your new authenticator, waiting for its first code.
type totpPendingView struct {
	QR            template.HTML
	Key           string
	Title         string
	Sub           string
	KeyLabel      string
	Note          string
	ConfirmLabel  string
	ConfirmButton string
	Cancel        string
}

// totpNewCodeView is a setup code just created.
type totpNewCodeView struct {
	Heading string
	Code    string
	Note    string
	Once    string
}

// totpAdminViews reports each configured admin, whether a secret is stored,
// and until when a live setup code for them lasts.
func (s *Server) totpAdminViews(ctx context.Context) []totpAdminView {
	now := s.now()
	out := make([]totpAdminView, 0, len(s.cfg.AdminEmails))
	for _, e := range s.cfg.AdminEmails {
		_, ok, err := s.store.GetTOTPSecret(ctx, e)
		if err != nil {
			slog.Error("totp status", "email", logValue(e), "err", logErr(err))
		}
		v := totpAdminView{Email: e, Enrolled: ok}
		if c, found, err := s.store.GetTOTPSetupCode(ctx, e); err != nil {
			slog.Error("setup code status", "email", logValue(e), "err", logErr(err))
		} else if found && now.Before(c.ExpiresAt) && !ok {
			v.CodeUntil = fmt.Sprintf(msgTOTPCodeWaiting, s.noticeStamp(c.ExpiresAt))
		}
		out = append(out, v)
	}
	return out
}

// totpPage builds the Admin 2FA page for the administrator viewing it.
func (s *Server) totpPage(r *http.Request, id *session.Identity) (*totpPageView, []totpAdminView, error) {
	ctx := r.Context()
	admins := s.totpAdminViews(ctx)
	v := &totpPageView{
		Sub: msgTOTPPageSubOff, OwnHeading: msgTOTPOwnHeading,
		AdminsHeading: msgTOTPAdminsHeading, ColAdmin: msgTOTPColAdmin, ColAuth: msgTOTPColAuth, ColCode: msgTOTPColCode,
		StatusSet: msgTOTPStatusSet, StatusNone: msgTOTPStatusNone, CodeNone: msgTOTPCodeNone,
		CreateCode: msgTOTPCreateCode, Remove: msgTOTPRemove,
	}
	if s.cfg.TOTPEnabled {
		v.Sub = msgTOTPPageSubOn
	}
	for i := range admins {
		if admins[i].Email == id.Email {
			admins[i].Self = true
			v.OwnHas = admins[i].Enrolled
		}
	}
	v.OwnText, v.OwnButton = msgTOTPOwnNone, msgTOTPOwnSetUp
	if v.OwnHas {
		v.OwnText, v.OwnButton, v.OwnCodeLabel = msgTOTPOwnHas, msgTOTPOwnReplace, msgTOTPOwnCurrentLabel
	}
	p, live, _, err := s.pendingFor(ctx, id, s.now(), store.TOTPSourceReplace)
	if err != nil {
		return nil, nil, err
	}
	if live {
		qr, key, _, err := s.pendingQR(p)
		if err != nil {
			return nil, nil, err
		}
		v.Pending = &totpPendingView{
			QR: qr, Key: key, Title: msgSetupAddTitle, Sub: msgSetupAddSub, KeyLabel: msgSetupKeyLabel,
			Note:         fmt.Sprintf(msgSetupPendingNote, renewWithin(totpPendingTTL)),
			ConfirmLabel: msgSetupConfirmLabel, ConfirmButton: msgSetupConfirmButton, Cancel: msgTOTPOwnCancel,
		}
		if v.OwnHas {
			v.Pending.Cancel = msgTOTPOwnKeep
		}
	}
	return v, admins, nil
}

// renderTOTPPage draws the Admin 2FA page, with a warning or a setup code
// just created.
func (s *Server) renderTOTPPage(w http.ResponseWriter, r *http.Request, status int, warning string, code *totpNewCodeView) {
	id, ok := s.readSession(r, s.now())
	if !ok {
		s.adminError(w, r)
		return
	}
	v, admins, err := s.totpPage(r, id)
	if err != nil {
		slog.Error("admin 2fa page", "email", logValue(id.Email), "err", logErr(err))
		s.adminError(w, r)
		return
	}
	v.NewCode = code
	s.renderAdmin(w, r, status, "admin_totp", adminData{
		Title: "Admin two-factor", TOTPAdmins: admins, TOTPPage: v, Warning: warning,
	})
}

// handleAdminTOTP shows the Admin 2FA page.
func (s *Server) handleAdminTOTP(w http.ResponseWriter, r *http.Request) {
	s.renderTOTPPage(w, r, http.StatusOK, "", nil)
}

// handleAdminTOTPCode creates a setup code for another administrator who has
// no authenticator, and shows it once. Only its hash is stored; a new code
// replaces the last one for the same address.
func (s *Server) handleAdminTOTPCode(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(w, r) {
		return
	}
	ctx, now, actor := r.Context(), s.now(), s.adminActor(r)
	target := normalizeEmail(r.PostFormValue("email"))
	switch {
	case !s.isAdminEmail(target):
		s.renderTOTPPage(w, r, http.StatusBadRequest, msgTOTPCodeNotAdmin, nil)
		return
	case target == actor:
		s.renderTOTPPage(w, r, http.StatusBadRequest, msgTOTPCodeSelf, nil)
		return
	}
	_, has, err := s.store.GetTOTPSecret(ctx, target)
	if err != nil {
		s.adminError(w, r)
		return
	}
	if has {
		s.renderTOTPPage(w, r, http.StatusConflict, fmt.Sprintf(msgTOTPCodeHasOne, target), nil)
		return
	}
	code, err := totp.NewSetupCode()
	if err != nil {
		s.adminError(w, r)
		return
	}
	until := now.Add(totpSetupCodeTTL)
	if err := s.store.SaveTOTPSetupCode(ctx, store.TOTPSetupCode{
		Email: target, CodeHash: otp.Hash(code), CreatedBy: actor, CreatedAt: now, ExpiresAt: until,
	}); err != nil {
		s.adminError(w, r)
		return
	}
	stamp := s.noticeStamp(until)
	s.auditAdmin(r, store.AdminActionTOTPSetupCode, target, fmt.Sprintf(msgTOTPAuditCodeExpires, stamp))
	s.emailOtherAdmins(actor, fmt.Sprintf(msgTOTPCodeSubject, target), []string{fmt.Sprintf(msgTOTPCodeLine, target, stamp)})
	// Rendered, not redirected, so the code is shown once and is in no
	// address or history; reloading the page drops it.
	s.renderTOTPPage(w, r, http.StatusOK, "", &totpNewCodeView{
		Heading: fmt.Sprintf(msgTOTPNewCodeHeading, target),
		Code:    totp.FormatSetupCode(code),
		Note:    fmt.Sprintf(msgTOTPNewCodeNote, target, stamp),
		Once:    msgTOTPNewCodeOnce,
	})
}

// handleAdminTOTPOwn starts a new authenticator for the administrator
// making the request: a new secret, kept against this session until its
// first code (handleAdminTOTPOwnConfirm).
//
// The admin tier alone is not enough, since it lasts adminStepMaxAge and a
// stolen session holds it too; the person proves themselves again first:
//
//   - with an authenticator, a right code from it, through the per-account
//     cap and the replay guard (checkTOTPCode), as adding a passkey asks;
//   - without one (TOTP off, or after a Remove), the rule for adding a
//     passkey with no further step (mayAddPasskeyNow): an emailed-code
//     sign-in within passkeyFreshness and, with TOTP on, a current admin
//     step. A session started with a passkey never qualifies, so one stolen
//     passkey cannot set up an authenticator that outlives its removal.
//
// An admin passkey is not taken as fresh proof here: an administrator
// whose phone is lost asks another for Remove and a setup code instead.
func (s *Server) handleAdminTOTPOwn(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(w, r) {
		return
	}
	ctx, now := r.Context(), s.now()
	id, ok := s.readSession(r, now)
	if !ok || id.Email != s.adminActor(r) {
		s.adminError(w, r)
		return
	}
	current, has, err := s.storedTOTPKey(ctx, id.Email)
	if err != nil {
		s.adminError(w, r)
		return
	}
	if has {
		code := strings.TrimSpace(r.PostFormValue("code"))
		if c := s.checkTOTPCode(r, id.Email, code, func() (totpKey, bool) { return current, true }, nil, now); c != codeOK {
			msg, status := ownStartMessage(c)
			s.renderTOTPPage(w, r, status, msg, nil)
			return
		}
	} else if !s.mayAddPasskeyNow(id, authz.RoleAdmin) {
		s.renderTOTPPage(w, r, http.StatusForbidden, fmt.Sprintf(msgTOTPOwnNotFresh, renewWithin(passkeyFreshness)), nil)
		return
	}
	if err := s.newPending(ctx, id, store.TOTPSourceReplace, "", now); err != nil {
		slog.Error("new authenticator", "email", logValue(id.Email), "err", logErr(err))
		s.adminError(w, r)
		return
	}
	http.Redirect(w, r, "/admin/totp", http.StatusSeeOther)
}

// ownStartMessage words a refused code from the current authenticator.
func ownStartMessage(c codeCheck) (string, int) {
	switch c {
	case codeBusy:
		return msgSetupTooMany, http.StatusTooManyRequests
	case codeUnavailable:
		return msgSetupUnavailable, http.StatusServiceUnavailable
	case codeLocked:
		return fmt.Sprintf(msgTOTPOwnCurrentLocked, renewWithin(totpLockoutWindow)), http.StatusTooManyRequests
	case codeReused:
		return msgTOTPOwnCurrentReused, http.StatusUnauthorized
	}
	return msgTOTPOwnCurrentWrong, http.StatusUnauthorized
}

// handleAdminTOTPOwnCancel drops the new authenticator before it is saved.
func (s *Server) handleAdminTOTPOwnCancel(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(w, r) {
		return
	}
	id, ok := s.readSession(r, s.now())
	if !ok {
		s.adminError(w, r)
		return
	}
	if _, live, expired, err := s.pendingFor(r.Context(), id, s.now(), store.TOTPSourceReplace); err == nil && (live || expired) {
		if err := s.store.DeleteTOTPPending(r.Context(), id.SID); err != nil {
			slog.Error("drop new authenticator", "email", logValue(id.Email), "err", logErr(err))
		}
	}
	http.Redirect(w, r, "/admin/totp", http.StatusSeeOther)
}

// handleAdminTOTPOwnConfirm takes the first code from the administrator's
// new authenticator and saves it. Replacing an authenticator ends every
// other session of theirs that has passed the admin step (a session does
// not record whether by the authenticator or an admin passkey, so all of
// them), under the lock a sign-in takes, before the new secret is saved
// (revokeAnd). This session continues: the code just entered is its second
// step, under a new token. Sessions that never passed the step hold no admin
// tier, so they are left alone.
func (s *Server) handleAdminTOTPOwnConfirm(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(w, r) {
		return
	}
	ctx, now := r.Context(), s.now()
	id, ok := s.readSession(r, now)
	if !ok || id.Email != s.adminActor(r) {
		s.adminError(w, r)
		return
	}
	p, live, _, err := s.pendingFor(ctx, id, now, store.TOTPSourceReplace)
	if err != nil {
		s.adminError(w, r)
		return
	}
	if !live {
		s.renderTOTPPage(w, r, http.StatusConflict, msgTOTPOwnExpired, nil)
		return
	}
	secret, err := s.secrets.Open(p.Secret)
	if err != nil {
		slog.Error("new authenticator cannot be opened", "email", logValue(id.Email), "err", logErr(err))
		s.adminError(w, r)
		return
	}
	if c := s.checkTOTPCode(r, id.Email, strings.TrimSpace(r.PostFormValue("code")), func() (totpKey, bool) { return totpKey{plain: secret}, true }, &p.UsedStep, now); c != codeOK {
		msg, status := confirmMessage(c)
		s.renderTOTPPage(w, r, status, msg, nil)
		return
	}
	_, had, err := s.store.GetTOTPSecret(ctx, id.Email)
	if err != nil {
		s.adminError(w, r)
		return
	}
	var keys []string
	if had {
		keys = []string{id.Email}
	}
	others := func(x *store.Session) bool {
		return had && x.Kind == "" && x.Email == id.Email && x.ID != id.SID && x.TOTP
	}
	err = s.revokeAnd(ctx, keys, others, now, func() error {
		return s.store.ConfirmTOTPPending(ctx, p, s.cfg.AdminEmails, now)
	})
	if errors.Is(err, store.ErrTOTPPendingGone) {
		s.renderTOTPPage(w, r, http.StatusConflict, msgTOTPOwnExpired, nil)
		return
	} else if err != nil {
		slog.Error("save authenticator", "email", logValue(id.Email), "err", logErr(err))
		s.renderTOTPPage(w, r, http.StatusInternalServerError, msgSetupFailed, nil)
		return
	}
	if _, err := s.spendFirstCode(ctx); err != nil {
		slog.Error("spend TOTP_SETUP_CODE", "err", logErr(err))
	}
	if had {
		s.auditAdmin(r, store.AdminActionTOTPReplace, id.Email, "")
		s.emailOtherAdmins(id.Email, fmt.Sprintf(msgTOTPReplaceSubject, id.Email), []string{fmt.Sprintf(msgTOTPReplaceLine, id.Email)})
	} else {
		s.auditAdmin(r, store.AdminActionTOTPEnrol, id.Email, msgTOTPAuditFromOwn)
		s.emailOtherAdmins(id.Email, fmt.Sprintf(msgTOTPEnrolSubject, id.Email), []string{fmt.Sprintf(msgTOTPEnrolLineOwn, id.Email)})
	}
	s.notifyAuthenticatorSetUp(id.Email, now)
	if err := s.grantAdminStep(w, r, id, now); errors.Is(err, errGrantGone) {
		s.sessions.ClearSession(w)
		http.Redirect(w, r, s.loginURL(s.cfg.PublicURL+"/admin/totp"), http.StatusFound)
		return
	} else if err != nil {
		slog.Error("admin step after a new authenticator", "email", logValue(id.Email), "err", logErr(err))
	}
	notice := "totp-saved"
	if had {
		notice = "totp-replaced"
	}
	s.redirectDone(w, r, "/admin/totp", notice, "")
}

// handleAdminTOTPRemove deletes an admin's TOTP secret. With TOTP enabled, that
// admin then cannot pass the admin step until they set up a new one, with a
// setup code from another administrator.
func (s *Server) handleAdminTOTPRemove(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(w, r) {
		return
	}
	emailAddr := normalizeEmail(r.PostFormValue("email"))
	if !plainAddress(emailAddr) {
		http.Redirect(w, r, "/admin/totp", http.StatusFound)
		return
	}
	// The authenticator may be lost or in someone else's hands: every
	// session it passed ends first, and the secret is removed only once
	// they have (revokeAnd).
	if err := s.revokeAnd(r.Context(), []string{emailAddr}, sessionsForKey(emailAddr), s.now(), func() error {
		return s.store.DeleteTOTPSecret(r.Context(), emailAddr)
	}); err != nil {
		s.adminError(w, r)
		return
	}
	s.auditAdmin(r, store.AdminActionTOTPRemove, emailAddr, "")
	s.emailOtherAdmins(s.adminActor(r), fmt.Sprintf(msgTOTPRemoveSubject, emailAddr), []string{fmt.Sprintf(msgTOTPRemoveLine, emailAddr)})
	s.redirectDone(w, r, "/admin/totp", "totp-removed", "")
}
