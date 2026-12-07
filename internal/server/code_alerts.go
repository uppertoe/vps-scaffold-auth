package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
)

// Every limit on sign-in codes bounds how fast a guesser can work, and none
// stops one who keeps going for weeks. The administrators are therefore told
// when an address reaches its daily ceiling or one of its codes is destroyed
// by wrong guesses, so that a slow attack is noticed. The person concerned is
// receiving codes they did not ask for, and the alert lets an administrator
// ask them.

type codeAlert int

const (
	codeAlertDaily      codeAlert = iota // the address reached its daily ceiling
	codeAlertBurned                      // a code was destroyed by wrong guesses
	codeAlertDailyWrong                  // the address reached its daily cap on wrong codes
)

// key is the address's entry in codeAlerts. The cap on wrong codes has an
// entry of its own, so that an alert about sends earlier in the day does not
// hold back the alert that the address can no longer sign in by code.
func (k codeAlert) key(addr string) string {
	if k == codeAlertDailyWrong {
		return "wrong " + addr
	}
	return addr
}

// maxCodeAlertsPerDay bounds the alerts sent for all addresses together, so
// that a party trying many addresses at once cannot flood the administrators'
// inboxes. Each alert is still logged.
const maxCodeAlertsPerDay = 10

// dailyOnce says yes to a key at most once a day.
type dailyOnce struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (d *dailyOnce) due(key string, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.last == nil {
		d.last = map[string]time.Time{}
	}
	if t, ok := d.last[key]; ok && now.Sub(t) < 24*time.Hour {
		return false
	}
	// Forget entries more than a day old, so the map holds at most a day of
	// alerted addresses.
	for k, t := range d.last {
		if now.Sub(t) >= 24*time.Hour {
			delete(d.last, k)
		}
	}
	d.last[key] = now
	return true
}

// dailyCount allows a fixed number of events in a day that starts at the
// first of them.
type dailyCount struct {
	mu    sync.Mutex
	start time.Time
	n     int
}

func (d *dailyCount) allow(limit int, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.start.IsZero() || now.Sub(d.start) >= 24*time.Hour {
		d.start, d.n = now, 0
	}
	if d.n >= limit {
		return false
	}
	d.n++
	return true
}

// alertAboutCodes emails the administrators about an address's sign-in codes,
// at most once a day for each address. Only an address that may sign in is
// reported (staff, or an app role; see currentRole): a code for any
// other address is a decoy that sends no mail, and a stranger could otherwise
// name addresses of their choosing in the administrators' inboxes.
func (s *Server) alertAboutCodes(addr string, kind codeAlert, now time.Time) {
	if len(s.cfg.AdminEmails) == 0 || s.currentRole(context.Background(), addr) == authz.RoleDeny {
		return
	}
	if !s.codeAlerts.due(kind.key(addr), now) {
		return
	}
	if !s.alertsPerDay.allow(maxCodeAlertsPerDay, now) {
		slog.Warn("code alert not sent: the day's alerts have been sent", "email", logValue(addr), "count", maxCodeAlertsPerDay)
		// Someone could spend the cap on other addresses first and then
		// work on the one they want unseen, so the first alert held back
		// says that alerts have stopped, once a day.
		if s.codeAlerts.due(overflowKey, now) {
			s.sendCodeAlerts(func(to, origin string) email.Message { return s.codeAlertOverflowEmail(to, origin, now) })
		}
		return
	}
	slog.Info("code alert", "email", logValue(addr), "kind", kind)
	s.sendCodeAlerts(func(to, origin string) email.Message { return s.codeAlertEmail(to, origin, addr, kind, now) })
}

// sitePausedKey marks the day's alert that the site's budget of wrong codes
// is spent, among the addresses in codeAlerts. It has no "@".
const sitePausedKey = "site paused"

// alertSitePaused emails the administrators, at most once a day, that the
// wrong codes for all addresses together have spent the day's budget, so
// that codes are now checked and sent only on a listed network or a known
// device. It is not held to maxCodeAlertsPerDay, which a campaign on many
// addresses would have spent first.
func (s *Server) alertSitePaused(now time.Time) {
	if len(s.cfg.AdminEmails) == 0 || !s.codeAlerts.due(sitePausedKey, now) {
		return
	}
	slog.Warn("code alert: the day's budget of wrong codes for all addresses is spent", "count", s.maxSiteDailyWrong())
	s.sendCodeAlerts(func(to, origin string) email.Message { return s.sitePausedEmail(to, origin, now) })
}

// sitePausedEmail is the alert that the site's budget is spent.
func (s *Server) sitePausedEmail(to, origin string, now time.Time) email.Message {
	stamp := s.noticeStamp(now)
	return s.adminAlert(to, origin, "Sign-in codes are paused for new devices today", []string{
		fmt.Sprintf("On %s, the wrong sign-in codes for all addresses together reached the daily limit of %d. Until the end of the day, the gateway will send and check codes only for people on the organisation's network or on a device they have signed in from in the past 30 days. Passkeys still work.", stamp, s.maxSiteDailyWrong()),
		"This may be a scripted attempt to guess codes for many addresses.",
	}, s.cfg.PublicURL+"/admin/access", "", now)
}

// msgAccessLogLead leads to the access log in an alert: in the plain text it
// is followed by the address, and in the HTML by a button named for the page.
const msgAccessLogLead = "The access log shows each attempt:"

// adminAlert is an alert to one administrator: its paragraphs, the line
// leading to the access log at link, and an optional quieter last line. The
// plain text has the same sentences in the same order, the access log's
// address after its lead. It runs on the send's goroutine (sendCodeAlerts),
// so it is given the gateway's origin rather than reading it.
func (s *Server) adminAlert(to, origin, subject string, paras []string, link, last string, now time.Time) email.Message {
	if s.alertBuilding != nil {
		s.alertBuilding()
	}
	var text strings.Builder
	blocks := make([]emailBlock, 0, len(paras)+2)
	for _, p := range paras {
		text.WriteString(p + "\n\n")
		blocks = append(blocks, para(p))
	}
	text.WriteString(msgAccessLogLead + " " + link + "\n")
	blocks = append(blocks, button(msgAccessLogLead, tabAccessLog, link))
	if last != "" {
		text.WriteString("\n" + last + "\n")
		blocks = append(blocks, muted(last))
	}
	return email.Message{To: to, Subject: subject, Text: text.String(), HTML: s.renderNoticeHTMLAt(origin, subject, paras[0], blocks, now)}
}

// overflowKey marks the day's "alerts have stopped" notice among the
// addresses in codeAlerts. It has no "@", so it is never an address.
const overflowKey = "overflow"

// sendCodeAlerts sends an alert to each administrator. build makes one
// administrator's message from the gateway's origin, and runs on the send's
// own goroutine, as sendCode builds its message: an alert can be raised while
// /request, /resend-code or /verify-code is being answered, and building and
// drawing a message takes tens of microseconds that would otherwise be added
// to that response, for an address that may sign in only (G11).
func (s *Server) sendCodeAlerts(build func(to, origin string) email.Message) {
	origin := s.publicOrigin()
	for _, to := range s.cfg.AdminEmails {
		s.sendNotice("code alert to "+to, func(ctx context.Context) error {
			return s.sender.Send(ctx, build(to, origin))
		})
	}
}

func (k codeAlert) String() string {
	switch k {
	case codeAlertBurned:
		return "code destroyed by wrong guesses"
	case codeAlertDailyWrong:
		return "daily cap on wrong codes reached"
	}
	return "daily ceiling reached"
}

// codeAlertEmail is the alert to one administrator.
func (s *Server) codeAlertEmail(to, origin, addr string, kind codeAlert, now time.Time) email.Message {
	stamp := s.noticeStamp(now)
	var subject, first string
	switch kind {
	case codeAlertDailyWrong:
		subject = "Sign-in codes for " + addr + " have reached the daily limit on wrong codes"
		first = fmt.Sprintf("On %s, %s reached the daily limit of %d wrong sign-in codes. The gateway will send and check no more codes for this address today. The person can still sign in with a passkey.", stamp, addr, s.maxDailyWrong())
	case codeAlertBurned:
		subject = "A sign-in code for " + addr + " has been destroyed"
		first = fmt.Sprintf("On %s, a sign-in code sent to %s received %d wrong guesses, so the gateway destroyed it. Nobody signed in with it.", stamp, addr, s.cfg.OTPMaxTotalAttempts)
	default:
		subject = "Sign-in codes for " + addr + " have reached the daily limit"
		first = fmt.Sprintf("On %s, %s reached the daily limit on sign-in codes. The gateway will send no more codes to this address today, except to a network it has recently signed in from.", stamp, addr)
	}
	link := s.cfg.PublicURL + "/admin/access?email=" + url.QueryEscape(addr)
	return s.adminAlert(to, origin, subject, []string{first,
		"If the person was not trying to sign in, someone else may be trying to guess their codes, and you may wish to ask them.",
	}, link, "The gateway sends this alert at most once a day for each address.", now)
}

// codeAlertOverflowEmail tells an administrator that the day's alerts have
// stopped.
func (s *Server) codeAlertOverflowEmail(to, origin string, now time.Time) email.Message {
	return s.adminAlert(to, origin, "Sign-in codes for many addresses have reached their limits", []string{
		fmt.Sprintf("More than %d addresses have reached the daily limit on sign-in codes, or had a code destroyed by wrong guesses, in the past day. The gateway will send no further alerts of this kind for up to a day. This may be a scripted attempt on many accounts.", maxCodeAlertsPerDay),
	}, s.cfg.PublicURL+"/admin/access", "", now)
}
