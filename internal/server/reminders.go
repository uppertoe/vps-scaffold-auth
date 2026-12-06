package server

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/safego"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Reminders before a role ends. Seven days before a person's role ends, the
// person and the administrator who gave it are emailed, once: the store
// records each reminder by assignment and end date, so a restart sends
// nothing twice, and an extended role is reminded again before its new end.

// reminderLead is how long before the end a reminder is sent.
const reminderLead = 7 * 24 * time.Hour

// reminderFirst is how soon after start the gateway first looks, and
// reminderEvery how often after that; variables so a test can shorten them.
var (
	reminderFirst = time.Minute
	reminderEvery = time.Hour
)

// The reminders' strings, approved on 13 November 2026.
const (
	msgEndsPersonSubject = "Your access to %s ends on %s"
	msgEndsPersonBody    = "Your access to %s as %s ends on %s. If you still need it after that date, you can ask %s to extend it.\n"
	msgEndsAdminSubject  = "Access for %s ends on %s"
	msgEndsAdminBody     = "%s holds %s in %s until %s. You can extend it on the app's page.\n\n%s\n"
	msgEndsNoAdmin       = "an administrator"
)

// StartReminders checks for roles about to end shortly after start and then
// every reminderEvery, until ctx ends.
func (s *Server) StartReminders(ctx context.Context) {
	first, every := reminderFirst, reminderEvery
	safego.Go("reminders", func() {
		t := time.NewTimer(first)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			// A round that panics is logged, and the next runs as usual.
			safego.Run("reminders", func() { s.sendReminders(ctx) })
			t.Reset(every)
		}
	})
}

// sendReminders emails the reminder for every person assignment that ends
// within reminderLead and has not been reminded yet. Each reminder is
// recorded before it is sent, so a failure to send is logged and not
// retried, rather than risking a second email.
func (s *Server) sendReminders(ctx context.Context) {
	now := s.now()
	as, err := s.store.ListRoleAssignments(ctx, "")
	if err != nil {
		slog.Error("reminders: reading assignments", "err", logErr(err))
		return
	}
	for _, a := range as {
		if a.Kind != store.AssignPerson || a.Until.IsZero() || !now.Before(a.Until) || a.Until.Sub(now) > reminderLead {
			continue
		}
		app, ok := s.appRoles.Apps[a.App]
		if !ok {
			continue
		}
		// A role kept for cards gives a person nothing, so its end needs no
		// reminder.
		if _, declared := app.Roles[a.Role]; !declared || app.CardRole(a.Role) {
			continue
		}
		first, err := s.store.MarkReminderSent(ctx, a.App, a.Role, a.Ref, a.Until, now)
		if err != nil {
			slog.Error("reminders: recording the reminder", "email", logValue(a.Ref), "err", logErr(err))
			continue
		}
		if !first {
			continue
		}
		for _, m := range s.reminderEmails(a) {
			msg := m
			s.sendNotice("reminder to "+msg.To, func(ctx context.Context) error { return s.sender.Send(ctx, msg) })
		}
	}
}

// reminderEmails are the two emails before an assignment ends: to the person,
// and to the administrator who gave the role, when there is one.
func (s *Server) reminderEmails(a store.RoleAssignment) []email.Message {
	app := s.appRoles.Apps[a.App]
	ends := s.longDate(a.Until.Add(-time.Second))
	role := roleLabel(app, a.Role)
	by := a.CreatedBy
	if by == "" {
		by = msgEndsNoAdmin
	}
	now := s.now()
	subject := fmt.Sprintf(msgEndsPersonSubject, app.Label, ends)
	body := fmt.Sprintf(msgEndsPersonBody, app.Label, role, ends, by)
	line := strings.TrimSuffix(body, "\n")
	out := []email.Message{{To: a.Ref, Subject: subject, Text: body, HTML: s.renderNoticeHTML(subject, line, []emailBlock{para(line)}, now)}}
	if a.CreatedBy != "" && strings.Contains(a.CreatedBy, "@") && a.CreatedBy != a.Ref {
		subject := fmt.Sprintf(msgEndsAdminSubject, a.Ref, ends)
		link := s.cfg.PublicURL + "/admin/apps/" + a.App
		// The body's sentence comes before the page's address, which the
		// HTML gives as a button named as the admin pages name it.
		lead, _, _ := strings.Cut(msgEndsAdminBody, "\n\n")
		line := fmt.Sprintf(lead, a.Ref, role, app.Label, ends)
		out = append(out, email.Message{
			To:      a.CreatedBy,
			Subject: subject,
			Text:    fmt.Sprintf(msgEndsAdminBody, a.Ref, role, app.Label, ends, link),
			HTML:    s.renderNoticeHTML(subject, line, []emailBlock{para(line), button("", msgWaitOpenApp, link)}, now),
		})
	}
	return out
}
