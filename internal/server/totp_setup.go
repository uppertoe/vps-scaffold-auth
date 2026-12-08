// Authenticator setup without the command line.
//
// An administrator never sees another's secret. Instead:
//
//   - Another administrator, holding the admin tier, creates a one-time setup
//     code for an address in ADMIN_EMAILS that has no authenticator (Admin
//     2FA page). Only the code's hash is stored; it lasts totpSetupCodeTTL,
//     and a new code for the same address replaces it.
//   - The first administrator, when no address in ADMIN_EMAILS has an
//     authenticator, may use TOTP_SETUP_CODE instead, once.
//   - At the admin door, an administrator with no authenticator, signed in
//     by email as that address, enters the code. A right code makes a new
//     secret, sealed and kept against this session only (totp_pending) for
//     totpPendingTTL, and shows its QR code and setup key on the door.
//   - The secret is saved only when the administrator enters a right code
//     from it, through the per-account cap and the replay guard, and saving
//     it spends the setup code (or the first-administrator code) in the same
//     transaction. That code is the second step, so the session then holds
//     the admin tier.
//   - An administrator holding the admin tier can set up a new authenticator
//     of their own the same way, from the Admin 2FA page, without a code.
//
// An inbox alone never yields the second factor: the email sign-in gets an
// administrator to the door, and the door asks for a code that was never
// emailed. Until the secret is confirmed, the session holds no admin tier.

package server

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/otp"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
	"github.com/uppertoe/vps-scaffold-auth/internal/totp"
)

const (
	// totpSetupCodeTTL is how long a setup code another administrator
	// creates lasts.
	totpSetupCodeTTL = 24 * time.Hour
	// totpPendingTTL is how long a new secret waits for its first code.
	totpPendingTTL = 15 * time.Minute
)

// setupAttemptKey keys the per-address count of setup codes entered, apart
// from the count of authenticator codes (both in totp_failures).
func setupAttemptKey(email string) string { return "setup:" + email }

// setupPage is the admin door for an administrator with no authenticator:
// the setup code form, or, once a code has been accepted, the new secret
// and the form for its first code.
type setupPage struct {
	Pending       bool
	QR            template.HTML
	Key           string
	Title         string
	Sub           string
	NoCode        string
	CodeLabel     string
	Continue      string
	KeyLabel      string
	Note          string
	ConfirmLabel  string
	ConfirmButton string
}

// firstCodeHonoured returns the hash of TOTP_SETUP_CODE while the gateway
// accepts it: it is set, it has not been spent, and no address in
// ADMIN_EMAILS has an authenticator.
func (s *Server) firstCodeHonoured(ctx context.Context) (string, bool, error) {
	if s.cfg.TOTPSetupCode == "" {
		return "", false, nil
	}
	h := otp.Hash(s.cfg.TOTPSetupCode)
	spent, err := s.store.TOTPSetupSpent(ctx, h)
	if err != nil || spent {
		return "", false, err
	}
	any, err := s.store.AnyTOTPSecret(ctx, s.cfg.AdminEmails)
	if err != nil || any {
		return "", false, err
	}
	return h, true, nil
}

// spendFirstCode records TOTP_SETUP_CODE as spent once any address in
// ADMIN_EMAILS has an authenticator, however it was set up (another
// administrator's setup code, the CLI, or the code itself), so that the
// value can never become valid again after every authenticator is removed.
// It runs at start-up and whenever an authenticator is saved, and reports
// whether an administrator has an authenticator.
func (s *Server) spendFirstCode(ctx context.Context) (bool, error) {
	any, err := s.store.AnyTOTPSecret(ctx, s.cfg.AdminEmails)
	if err != nil || !any || s.cfg.TOTPSetupCode == "" {
		return any, err
	}
	return true, s.store.SpendTOTPSetupCode(ctx, otp.Hash(s.cfg.TOTPSetupCode), "", s.now())
}

// logFirstCode says at start-up whether TOTP_SETUP_CODE will be accepted,
// and tells the owner to remove it once it will not be. It spends the code
// first if an administrator already has an authenticator (spendFirstCode).
func (s *Server) logFirstCode(ctx context.Context) {
	if s.cfg.TOTPSetupCode == "" {
		return
	}
	spent, err := s.store.TOTPSetupSpent(ctx, otp.Hash(s.cfg.TOTPSetupCode))
	if err != nil {
		slog.Error("TOTP_SETUP_CODE", "err", logErr(err))
		return
	}
	any, err := s.spendFirstCode(ctx)
	if err != nil {
		slog.Error("TOTP_SETUP_CODE", "err", logErr(err))
		return
	}
	switch {
	case spent:
		slog.Warn(msgFirstCodeSpent)
	case any:
		slog.Warn(msgFirstCodeHasOne)
	default:
		slog.Info(msgFirstCodeHonoured)
	}
}

// matchSetupCode checks a typed code against the address's setup code and,
// while it is honoured, TOTP_SETUP_CODE. Each comparison is of hashes, in
// constant time; both are made whichever matches.
func (s *Server) matchSetupCode(ctx context.Context, emailAddr, typed string, now time.Time) (source, codeHash string, ok bool, err error) {
	c, found, err := s.store.GetTOTPSetupCode(ctx, emailAddr)
	if err != nil {
		return "", "", false, err
	}
	fh, honoured, err := s.firstCodeHonoured(ctx)
	if err != nil {
		return "", "", false, err
	}
	issued := found && now.Before(c.ExpiresAt) && otp.Equal(c.CodeHash, otp.Hash(totp.NormalizeSetupCode(typed)))
	first := honoured && otp.Equal(fh, otp.Hash(strings.TrimSpace(typed)))
	switch {
	case issued:
		return store.TOTPSourceCode, c.CodeHash, true, nil
	case first:
		return store.TOTPSourceFirst, fh, true, nil
	}
	return "", "", false, nil
}

// pendingFor returns the session's pending secret if it is for the
// session's own address and from one of sources. live is false for none or
// an expired one; expired reports the latter.
func (s *Server) pendingFor(ctx context.Context, id *session.Identity, now time.Time, sources ...string) (p store.TOTPPending, live, expired bool, err error) {
	if id.SID == 0 {
		return store.TOTPPending{}, false, false, nil
	}
	p, ok, err := s.store.GetTOTPPending(ctx, id.SID)
	if err != nil || !ok || p.Email != id.Email {
		return store.TOTPPending{}, false, false, err
	}
	known := false
	for _, src := range sources {
		known = known || p.Source == src
	}
	if !known {
		return store.TOTPPending{}, false, false, nil
	}
	if !now.Before(p.ExpiresAt) {
		return p, false, true, nil
	}
	return p, true, false, nil
}

// newPending makes a new secret for the session and keeps it, sealed, until
// its first code or totpPendingTTL.
func (s *Server) newPending(ctx context.Context, id *session.Identity, source, codeHash string, now time.Time) error {
	if id.SID == 0 {
		return errors.New("the session has no row")
	}
	en, err := totp.Enroll(s.totpIssuer(), id.Email)
	if err != nil {
		return err
	}
	sealed, err := s.secrets.Seal(en.Secret)
	if err != nil {
		return err
	}
	return s.store.SaveTOTPPending(ctx, store.TOTPPending{
		SessionID: id.SID, Email: id.Email, Secret: sealed, Source: source, CodeHash: codeHash,
		ExpiresAt: now.Add(totpPendingTTL),
	}, now)
}

// pendingQR opens a pending secret and draws what the person adds to their
// app: the QR code of its otpauth URL, and the key grouped in fours.
func (s *Server) pendingQR(p store.TOTPPending) (template.HTML, string, string, error) {
	secret, err := s.secrets.Open(p.Secret)
	if err != nil {
		return "", "", "", err
	}
	u, err := totp.KeyURL(s.totpIssuer(), p.Email, secret)
	if err != nil {
		return "", "", "", err
	}
	svg, err := totp.QRSVG(u)
	if err != nil {
		return "", "", "", err
	}
	// The SVG is built from module coordinates alone (totp.QRSVG).
	return template.HTML(svg), groupKey(secret), secret, nil //nolint:gosec // generated markup, no input
}

// groupKey shows a base32 secret in groups of four, as authenticator apps
// accept it typed.
func groupKey(secret string) string {
	var b strings.Builder
	for i, r := range secret {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// codeCheck is the outcome of checking an authenticator code.
type codeCheck int

const (
	codeOK codeCheck = iota
	codeBusy
	codeUnavailable
	codeLocked
	codeWrong
	codeReused
)

// totpAheadSteps is how far (ten steps, five minutes) a stored step may be
// beyond the latest step a code can have now before checkTOTPCode takes it
// for one a clock that ran ahead wrote, and overwrites it.
const totpAheadSteps = 10

// checkTOTPCode checks an authenticator code against a secret, under the
// per-network cap, the per-account cap (reserved before the check, so
// concurrent submissions cannot pass it together) and the replay guard. The
// secret is read only after the caps are passed.
//
// The replay guard is the stored step: a code checked against the stored
// secret (pending nil) is accepted only once its time step has been recorded
// in the database as later than the last one accepted (UseTOTPStep), before
// anything is granted, so a restart cannot let it be used again and two
// requests racing with it cannot both pass. A pending secret is not stored
// yet: its code's step is written to *pending, and saved with the secret
// (ConfirmTOTPPending). The memory guard (totpReplay) is kept as a fast
// path in front of both; a code checked against the stored secret is
// remembered there only once its step has been written, so a code refused
// because the database could not be written can be entered again.
//
// The step's write names the sealed secret the code was checked against, so
// a code from a secret replaced meanwhile is refused. A stored step more
// than totpAheadSteps beyond the latest step a code can have now is taken to
// have been written while the clock ran ahead, and is overwritten (logged at
// WARN), rather than refusing every code until the clock catches up.
func (s *Server) checkTOTPCode(r *http.Request, emailAddr, code string, secret func() (totpKey, bool), pending *int64, now time.Time) codeCheck {
	ip := clientIP(r)
	if !s.wrongCodes.Allow(limitKey(ip)) {
		return codeBusy
	}
	n, err := s.store.ReserveTOTPAttempt(r.Context(), emailAddr, totpLockoutWindow, now)
	if err != nil {
		slog.Error("reserve totp attempt", "email", logValue(emailAddr), "err", logErr(err))
		return codeUnavailable
	}
	if n > s.cfg.OTPMaxAttempts {
		s.recordAuth(r, emailAddr, store.AuthEventTOTP, store.AuthOutcomeLockedOut)
		return codeLocked
	}
	key, ok := secret()
	step, valid := totp.ValidateStep(code, key.plain)
	if !ok || !valid {
		s.recordAuth(r, emailAddr, store.AuthEventTOTP, store.AuthOutcomeWrongCode)
		return codeWrong
	}
	if s.totpReplay.used(emailAddr, code) {
		s.recordAuth(r, emailAddr, store.AuthEventTOTP, store.AuthOutcomeReplayed)
		return codeReused
	}
	if pending != nil {
		*pending = step
	} else if fresh, ahead, err := s.store.UseTOTPStep(r.Context(), emailAddr, key.sealed, step, totp.MaxStep()+totpAheadSteps); err != nil {
		slog.Error("record totp step", "email", logValue(emailAddr), "err", logErr(err))
		return codeUnavailable
	} else if !fresh {
		s.recordAuth(r, emailAddr, store.AuthEventTOTP, store.AuthOutcomeReplayed)
		return codeReused
	} else if ahead {
		slog.Warn("totp: the last step stored was ahead of the clock, as a clock that ran ahead would leave it; it has been replaced by this code's", "email", logValue(emailAddr))
	}
	s.totpReplay.remember(emailAddr, code)
	s.wrongCodes.Refund(limitKey(ip))
	if err := s.store.ClearTOTPFailures(r.Context(), emailAddr); err != nil {
		slog.Error("clear totp failures", "email", logValue(emailAddr), "err", logErr(err))
	}
	s.recordAuth(r, emailAddr, store.AuthEventTOTP, store.AuthOutcomeOK)
	return codeOK
}

// confirmMessage words a refused first code from a new authenticator.
func confirmMessage(c codeCheck) (string, int) {
	switch c {
	case codeBusy:
		return msgSetupTooMany, http.StatusTooManyRequests
	case codeUnavailable:
		return msgSetupUnavailable, http.StatusServiceUnavailable
	case codeLocked:
		return fmt.Sprintf(msgSetupConfirmLocked, renewWithin(totpLockoutWindow)), http.StatusTooManyRequests
	case codeReused:
		return msgSetupConfirmReused, http.StatusUnauthorized
	}
	return msgSetupConfirmWrong, http.StatusUnauthorized
}

// grantAdminStep gives the session the admin tier under a new token
// (startSession replaces the old one), keeping its sign-in time and passkey.
// SID names the session being replaced: if it has been ended meanwhile, no
// new session starts and errGrantGone is returned.
func (s *Server) grantAdminStep(w http.ResponseWriter, r *http.Request, id *session.Identity, now time.Time) error {
	next := session.Identity{Email: id.Email, TOTP: true, Step: now.Unix(), PK: id.PK, Auth: id.Auth, SID: id.SID}
	next.Groups = s.computeGroups(r.Context(), id.Email, authz.RoleAdmin)
	return s.startSession(w, r, next, s.sessions.SessionTTL(id), now)
}

// renderSetup draws the admin door for an administrator with no
// authenticator: the setup code form, or the pending secret and the form for
// its first code.
func (s *Server) renderSetup(w http.ResponseWriter, r *http.Request, id *session.Identity, rd string, status int, msg string) {
	ctx, now := r.Context(), s.now()
	fail := func() {
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong", Redirect: rd})
	}
	p, live, expired, err := s.pendingFor(ctx, id, now, store.TOTPSourceCode, store.TOTPSourceFirst)
	if err != nil {
		fail()
		return
	}
	if expired {
		if err := s.store.DeleteTOTPPending(ctx, id.SID); err != nil {
			slog.Error("delete expired pending authenticator", "email", logValue(id.Email), "err", logErr(err))
		}
		if msg == "" {
			msg = msgSetupKeyExpired
		}
	}
	csrf, err := s.sessions.EnsureCSRF(w, r, csrfTTL, now)
	if err != nil {
		fail()
		return
	}
	v := &setupPage{
		Title: msgSetupTitle, Sub: msgSetupSub, NoCode: msgSetupNoCode,
		CodeLabel: msgSetupCodeLabel, Continue: msgSetupContinue,
	}
	if live {
		qr, key, _, err := s.pendingQR(p)
		if err != nil {
			slog.Error("pending authenticator cannot be shown", "email", logValue(id.Email), "err", logErr(err))
			fail()
			return
		}
		v.Pending, v.QR, v.Key = true, qr, key
		v.Title, v.Sub, v.KeyLabel = msgSetupAddTitle, msgSetupAddSub, msgSetupKeyLabel
		v.Note = fmt.Sprintf(msgSetupPendingNote, renewWithin(totpPendingTTL))
		v.ConfirmLabel, v.ConfirmButton = msgSetupConfirmLabel, msgSetupConfirmButton
	}
	s.render(w, status, "totp_setup", pageData{Redirect: rd, CSRF: csrf, Error: msg, Identity: id.Email, Setup: v})
}

// doorPost opens a post to the admin door's setup forms: the same origin, a
// normal sign-in of a current administrator, and the form token. It writes
// the response and returns ok=false when the post goes no further.
func (s *Server) doorPost(w http.ResponseWriter, r *http.Request, now time.Time) (*session.Identity, string, bool) {
	if !s.requireSameOrigin(w, r) {
		return nil, "", false
	}
	rd := authz.SafeRedirect(r.PostFormValue("rd"), s.cfg.Domain, "")
	id, ok := s.stepUpSession(r)
	if !ok {
		http.Redirect(w, r, s.loginURL(s.stepUpURL(rd)), http.StatusFound)
		return nil, "", false
	}
	if s.adminTierHeld(id) {
		http.Redirect(w, r, s.adminDest(rd), http.StatusFound)
		return nil, "", false
	}
	if !s.sessions.VerifyCSRF(r, r.PostFormValue("csrf"), now) {
		s.renderStepUp(w, r, id, rd, http.StatusForbidden, msgSetupPageExpired)
		return nil, "", false
	}
	// An administrator who has an authenticator uses it at the door.
	_, has, err := s.store.GetTOTPSecret(r.Context(), id.Email)
	if err != nil {
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong", Redirect: rd})
		return nil, "", false
	}
	if has {
		http.Redirect(w, r, s.stepUpURL(rd), http.StatusFound)
		return nil, "", false
	}
	return id, rd, true
}

// handleTOTPSetup takes a setup code at the admin door. A right code makes a
// new secret for this session, which the door then shows. The code is not
// spent until the secret is confirmed (handleTOTPSetupConfirm), so a person
// who loses the page can enter it again within its day.
func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	id, rd, ok := s.doorPost(w, r, now)
	if !ok {
		return
	}
	ctx, ip := r.Context(), clientIP(r)
	if !s.wrongCodes.Allow(limitKey(ip)) {
		s.renderSetup(w, r, id, rd, http.StatusTooManyRequests, msgSetupTooMany)
		return
	}
	n, err := s.store.ReserveTOTPAttempt(ctx, setupAttemptKey(id.Email), totpLockoutWindow, now)
	if err != nil {
		slog.Error("reserve setup code attempt", "email", logValue(id.Email), "err", logErr(err))
		s.renderSetup(w, r, id, rd, http.StatusServiceUnavailable, msgSetupUnavailable)
		return
	}
	if n > s.cfg.OTPMaxAttempts {
		s.recordAuth(r, id.Email, store.AuthEventTOTPSetup, store.AuthOutcomeLockedOut)
		s.renderSetup(w, r, id, rd, http.StatusTooManyRequests, fmt.Sprintf(msgSetupLocked, renewWithin(totpLockoutWindow)))
		return
	}
	source, codeHash, ok, err := s.matchSetupCode(ctx, id.Email, r.PostFormValue("code"), now)
	if err != nil {
		slog.Error("check setup code", "email", logValue(id.Email), "err", logErr(err))
		s.renderSetup(w, r, id, rd, http.StatusServiceUnavailable, msgSetupUnavailable)
		return
	}
	if !ok {
		s.recordAuth(r, id.Email, store.AuthEventTOTPSetup, store.AuthOutcomeWrongCode)
		s.renderSetup(w, r, id, rd, http.StatusUnauthorized, msgSetupWrong)
		return
	}
	s.wrongCodes.Refund(limitKey(ip))
	if err := s.store.ClearTOTPFailures(ctx, setupAttemptKey(id.Email)); err != nil {
		slog.Error("clear setup code attempts", "email", logValue(id.Email), "err", logErr(err))
	}
	if err := s.newPending(ctx, id, source, codeHash, now); err != nil {
		slog.Error("new pending authenticator", "email", logValue(id.Email), "err", logErr(err))
		s.renderSetup(w, r, id, rd, http.StatusInternalServerError, msgSetupFailed)
		return
	}
	s.recordAuth(r, id.Email, store.AuthEventTOTPSetup, store.AuthOutcomeOK)
	// The door shows the new secret; a redirect, so a reload does not post
	// the code again. Neither the code nor the secret is in the address.
	http.Redirect(w, r, s.stepUpURL(rd), http.StatusSeeOther)
}

// handleTOTPSetupConfirm takes the first code from a new authenticator at
// the admin door. A right code saves the secret, spends the setup code in the
// same transaction, and counts as the second step.
func (s *Server) handleTOTPSetupConfirm(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	id, rd, ok := s.doorPost(w, r, now)
	if !ok {
		return
	}
	ctx := r.Context()
	p, live, _, err := s.pendingFor(ctx, id, now, store.TOTPSourceCode, store.TOTPSourceFirst)
	if err != nil {
		s.renderSetup(w, r, id, rd, http.StatusServiceUnavailable, msgSetupUnavailable)
		return
	}
	if !live {
		s.renderSetup(w, r, id, rd, http.StatusConflict, msgSetupKeyExpired)
		return
	}
	secret, err := s.secrets.Open(p.Secret)
	if err != nil {
		slog.Error("pending authenticator cannot be opened", "email", logValue(id.Email), "err", logErr(err))
		s.renderSetup(w, r, id, rd, http.StatusInternalServerError, msgSetupFailed)
		return
	}
	if c := s.checkTOTPCode(r, id.Email, strings.TrimSpace(r.PostFormValue("code")), func() (totpKey, bool) { return totpKey{plain: secret}, true }, &p.UsedStep, now); c != codeOK {
		msg, status := confirmMessage(c)
		s.renderSetup(w, r, id, rd, status, msg)
		return
	}
	var issuer string
	if p.Source == store.TOTPSourceCode {
		if c, ok, err := s.store.GetTOTPSetupCode(ctx, id.Email); err == nil && ok && c.CodeHash == p.CodeHash {
			issuer = c.CreatedBy
		}
	}
	if err := s.store.ConfirmTOTPPending(ctx, p, s.cfg.AdminEmails, now); err != nil {
		switch {
		case errors.Is(err, store.ErrTOTPPendingGone):
			s.renderSetup(w, r, id, rd, http.StatusConflict, msgSetupKeyExpired)
		case errors.Is(err, store.ErrTOTPSetupCodeGone), errors.Is(err, store.ErrTOTPSecretExists):
			// The pending secret can never be saved now; drop it, so the
			// door asks for a new setup code.
			if err := s.store.DeleteTOTPPending(ctx, id.SID); err != nil {
				slog.Error("drop pending authenticator", "email", logValue(id.Email), "err", logErr(err))
			}
			s.renderSetup(w, r, id, rd, http.StatusConflict, msgSetupCodeGone)
		default:
			slog.Error("save authenticator", "email", logValue(id.Email), "err", logErr(err))
			s.renderSetup(w, r, id, rd, http.StatusInternalServerError, msgSetupFailed)
		}
		return
	}
	if _, err := s.spendFirstCode(ctx); err != nil {
		slog.Error("spend TOTP_SETUP_CODE", "err", logErr(err))
	}
	detail, line := msgTOTPAuditFromFirst, fmt.Sprintf(msgTOTPEnrolLineFirst, id.Email)
	if p.Source == store.TOTPSourceCode {
		detail, line = fmt.Sprintf(msgTOTPAuditFromCode, issuer), fmt.Sprintf(msgTOTPEnrolLineCode, id.Email, issuer)
	}
	s.recordAdminEvent(r, id.Email, store.AdminActionTOTPEnrol, id.Email, detail)
	s.emailOtherAdmins(id.Email, fmt.Sprintf(msgTOTPEnrolSubject, id.Email), []string{line})
	s.notifyAuthenticatorSetUp(id.Email, now)

	if err := s.grantAdminStep(w, r, id, now); errors.Is(err, errGrantGone) {
		s.sessions.ClearSession(w)
		http.Redirect(w, r, s.loginURL(s.stepUpURL(rd)), http.StatusFound)
		return
	} else if err != nil {
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong", Redirect: rd})
		return
	}
	dest := s.adminDest(rd)
	if s.shouldOfferAdminPasskey(r, id.Email) && s.offerAdminPasskey(w, r, id.Email, dest) {
		return
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

// recordAdminEvent records an administrative action by actor. auditAdmin
// is this for a request behind requireAdmin; the admin door, which is not,
// names its actor itself.
func (s *Server) recordAdminEvent(r *http.Request, actor, action, target, detail string) {
	if err := s.store.RecordAdminEvent(r.Context(), store.AdminEvent{
		Actor:     actor,
		Action:    action,
		Target:    target,
		Detail:    detail,
		ClientIP:  clientIP(r),
		UserAgent: clampUserAgent(r.UserAgent()),
		CreatedAt: s.now(),
	}); err != nil {
		slog.Error("record admin event", "action", action, "actor", logValue(actor), "target", logValue(target), "err", logErr(err))
	}
}

// notifyAuthenticatorSetUp emails an administrator that an authenticator
// has been set up for their account, so that one set up by someone else is
// noticed.
func (s *Server) notifyAuthenticatorSetUp(to string, now time.Time) {
	msg := s.authenticatorSetUpEmail(to, now)
	s.sendNotice("authenticator notice to "+to, func(ctx context.Context) error { return s.sender.Send(ctx, msg) })
}

func (s *Server) authenticatorSetUpEmail(to string, now time.Time) email.Message {
	first := fmt.Sprintf(msgTOTPMailFirst, s.relyingParty().ID, s.noticeStamp(now))
	return s.personalNotice(to, msgTOTPMailSubject, first, msgTOTPMailOK, msgTOTPMailNotYou, msgTOTPMailLink, s.cfg.PublicURL+"/admin/totp", now)
}
