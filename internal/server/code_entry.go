// The code page's boxes (/code.js) and its "Send a new code".

package server

import (
	_ "embed"
	"math"
	"net/http"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

//go:embed static/code.js
var codeScript []byte

// handleCodeScript serves /code.js, which draws a code field as a row of
// boxes over the field and sends the form once the code is complete. It
// needs nothing from the request and holds nothing secret.
func (s *Server) handleCodeScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(codeScript)
}

// resendWait is how many whole seconds remain before this browser may ask
// for a new code: the resend cooldown less the time since it last asked
// (sent, from its own sign-in state). It is never worked out from the stored
// code, which belongs to whoever last asked for the address: another
// browser's wait would tell this one that someone is signing in. A state
// from before the time was recorded waits nothing.
func (s *Server) resendWait(sent int64, now time.Time) int {
	if sent <= 0 {
		return 0
	}
	left := s.cfg.OTPResendCooldown - now.Sub(time.Unix(sent, 0))
	if left <= 0 {
		return 0
	}
	return int(math.Ceil(left.Seconds()))
}

// handleResendCode is "Send a new code" on the code page. It sends a new
// code to the address the sign-in state names, through the same cooldown,
// send limits and decoys as the first request (issueCode), and shows the
// code page again. Pressed before this browser's own wait is over, it sends
// nothing and the page shows the time left. issueCode still applies the real
// cooldown to the address, silently, so a press may send nothing; the page
// says so only as the first request's page does ("If … can sign in"). The address comes only from the state
// cookie, never from the form, so the button cannot send a code anywhere
// else.
func (s *Server) handleResendCode(w http.ResponseWriter, r *http.Request) {
	if !s.requireSignInOrigin(w, r, s.onwardFromSignIn(r)) {
		return
	}
	now := s.now()
	if !s.ipLimiter.Allow(clientKey(r)) {
		s.render(w, http.StatusTooManyRequests, "message", pageData{
			Title:   "Too many requests",
			Message: "Please wait a little while and try again.",
		})
		return
	}
	st, ok := s.sessions.ReadState(r, now)
	if !ok || st.Email == "" || st.Invite != 0 {
		http.Redirect(w, r, s.cfg.PublicURL+"/login", http.StatusSeeOther)
		return
	}
	rd := authz.SafeRedirect(st.Redirect, s.cfg.Domain, "")
	if s.rolesUnavailable(r.Context()) {
		s.renderUnavailable(w, rd)
		return
	}
	resent, sent, auto := false, st.Sent, false
	if s.resendWait(st.Sent, now) == 0 {
		permitted := s.loginRole(r.Context(), st.Email, s.openForSignIn(r, rd)) != authz.RoleDeny
		held := s.issueCode(r, st.Email, permitted, s.powSolved(r, st.Email, now), now)
		// The state lasts as long as the new code. A code held for the pause
		// leaves the wait unstarted, as /request does.
		sent = now.Unix()
		if held {
			sent = 0
		}
		auto = powAuto(r, held)
		if err := s.sessions.SetState(w, session.State{Email: st.Email, Redirect: rd, Remember: st.Remember, Sent: sent, Handoff: st.Handoff}, s.cfg.OTPTTL, now); err != nil {
			s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong", Redirect: rd})
			return
		}
		// The send code.js makes by itself for a held code (auto) is not
		// announced: the page already says that a code was emailed. The
		// marker changes nothing else.
		resent = r.PostFormValue("auto") == ""
	}
	s.render(w, http.StatusOK, "code", pageData{Email: st.Email, Redirect: rd, Remember: st.Remember, Resent: resent,
		ResendWait:    s.resendWait(sent, now),
		AddressNotice: s.addressNotice(r.Context(), st.Email, rd),
		PoW:           s.powFor(r, st.Email, now, auto)})
}
