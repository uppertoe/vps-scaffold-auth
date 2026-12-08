// The automatic access review: a role given to one person that the person
// has not used for ACCESS_REVIEW_UNUSED is removed, after a notice, and the
// administrators are sent a summary each week.

package server

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/safego"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// accessReviewRelease names the release that started the access review. The
// time it first ran on a database (Server.reviewSince) starts the clock of
// every grant given before it, so no role is due for removal until
// ACCESS_REVIEW_UNUSED after the upgrade, whatever the grant's age.
const accessReviewRelease = "access-review"

// reviewFirst is how soon after start the review first runs, and reviewEvery
// how often after that; variables so a test can shorten them.
var (
	reviewFirst = 2 * time.Minute
	reviewEvery = 24 * time.Hour
)

// roleUseLog records, off the database for all but one request a day, when
// each person was last admitted to each app. /verify runs on every request,
// so the first admission of each (person, app) in a UTC day is written and
// every later one that day is a map lookup. The write happens at once, not
// at a later flush, so a crash loses nothing that was written; what the
// table holds is the first admission of the person's latest day of use, at
// most a day earlier than the true last use.
type roleUseLog struct {
	store store.Store

	mu   sync.Mutex
	day  int64
	seen map[store.RoleUseKey]struct{}
}

func newRoleUseLog(st store.Store) *roleUseLog {
	return &roleUseLog{store: st, seen: map[store.RoleUseKey]struct{}{}}
}

// record notes that email was admitted to app at now. counts, when not nil,
// decides whether the admission is use at all; it is asked only at the
// first admission of the pair in the day, so its cost is paid once a day.
func (l *roleUseLog) record(ctx context.Context, email, app string, now time.Time, counts func() bool) {
	k := store.RoleUseKey{Email: strings.ToLower(email), App: app}
	day := now.Unix() / 86400
	l.mu.Lock()
	if day != l.day {
		l.day = day
		l.seen = map[store.RoleUseKey]struct{}{}
	}
	if _, ok := l.seen[k]; ok {
		l.mu.Unlock()
		return
	}
	l.seen[k] = struct{}{}
	l.mu.Unlock()
	if counts != nil && !counts() {
		return
	}
	if err := l.store.RecordRoleUse(ctx, k.Email, k.App, now); err != nil {
		slog.Error("record role use", "email", logValue(k.Email), "app", logValue(app), "err", logErr(err))
		// The next admission today tries again.
		l.mu.Lock()
		if l.day == day {
			delete(l.seen, k)
		}
		l.mu.Unlock()
	}
}

// holdsPersonGrant reports whether email holds a current grant of any role
// in app given to them by address. A guest session counts as use only then,
// so a stranger admitted through the guests' grant writes no row.
func (s *Server) holdsPersonGrant(ctx context.Context, email, app string, now time.Time) bool {
	email = strings.ToLower(email)
	for _, a := range s.roleData(ctx).assignments {
		if a.Kind == store.AssignPerson && a.App == app && a.Ref == email && (a.Until.IsZero() || now.Before(a.Until)) {
			return true
		}
	}
	return false
}

// StartAccessReview runs the review shortly after start and then every
// reviewEvery, until ctx ends. Each run is idempotent, so a restart, which
// runs it again, sends and removes nothing twice. Only one gateway process
// uses a database (lockDatabase), so no two runs race.
func (s *Server) StartAccessReview(ctx context.Context) {
	first, every := reviewFirst, reviewEvery
	safego.Go("access review", func() {
		t := time.NewTimer(first)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			// A run that panics is logged, and the next runs as usual.
			safego.Run("access review", func() { s.runAccessReview(ctx) })
			t.Reset(every)
		}
	})
}

// reviewGrant is one person grant the review looks at, with its clock.
type reviewGrant struct {
	a store.RoleAssignment
	// start is when the grant's clock started: the latest of the day it was
	// given, the review's first run and the person's last use of the app.
	start time.Time
	// removeOn is when the grant is removed, once a notice has been sent.
	removeOn time.Time
}

// reviewable reports whether the review looks at a: only a grant to one
// person, of a role the manifest declares and a person can hold. A domain
// group's, a list's, a network's, the guests' and a card's are never
// touched, and a grant the manifest no longer declares is left to the app's
// page, where it gives nothing.
func (s *Server) reviewable(a store.RoleAssignment) bool {
	if a.Kind != store.AssignPerson {
		return false
	}
	app, ok := s.appRoles.Apps[a.App]
	if !ok {
		return false
	}
	_, declared := app.Roles[a.Role]
	return declared && !app.CardRole(a.Role)
}

// grantStart is when a grant's clock started.
func (s *Server) grantStart(a store.RoleAssignment, lastUse time.Time) time.Time {
	start := a.CreatedAt
	for _, t := range []time.Time{s.reviewSince, lastUse} {
		if t.After(start) {
			start = t
		}
	}
	return start
}

// reviewDue reports whether the person's grant of as's role, as the world
// holds it, has reached the point where the review sends its notice, so an
// administrator who gives it again is saving something, and when the review
// will remove it. It applies the review's own exemptions: a grant that ends
// by itself before its removal is never due.
func (s *Server) reviewDue(ctx context.Context, w *rolesWorld, as store.RoleAssignment) (time.Time, bool) {
	unused, lead := s.cfg.AccessReviewUnused, s.cfg.AccessReviewNotice
	if unused == 0 || as.Kind != store.AssignPerson {
		return time.Time{}, false
	}
	now := s.now()
	for _, x := range w.assigned(as.App, as.Role) {
		if x.Kind != store.AssignPerson || x.Ref != as.Ref || !s.reviewable(x) {
			continue
		}
		last, err := s.store.LastRoleUse(ctx, x.Ref, x.App)
		if err != nil {
			return time.Time{}, false
		}
		start := s.grantStart(x, last)
		if !unusedDue(start, now, unused-lead) || (!x.Until.IsZero() && !x.Until.After(start.Add(unused))) {
			return time.Time{}, false
		}
		// The removal waits for a notice's whole lead: from the notice
		// already sent for this start of the clock, or from now.
		removeOn := latest(start.Add(unused), now.Add(lead))
		notices, err := s.store.ListUnusedNotices(ctx)
		if err != nil {
			return time.Time{}, false
		}
		for _, n := range notices {
			if n.App == x.App && n.Role == x.Role && n.Ref == x.Ref && n.Basis.Equal(start) {
				removeOn = latest(start.Add(unused), n.SentAt.Add(lead))
			}
		}
		return removeOn, true
	}
	return time.Time{}, false
}

// unusedDue reports whether a grant whose clock started at start has gone
// unused for the whole period by now.
func unusedDue(start, now time.Time, unused time.Duration) bool {
	return !now.Before(start.Add(unused))
}

// reviewMargin is how much longer than the period and the notice together
// the review's records are kept, at the least.
const reviewMargin = 30 * 24 * time.Hour

// reviewRetention is how long the records of use, the notices and the
// summaries are kept: a year, or the period, the notice and reviewMargin
// together when that is longer, so no use is forgotten while a grant's
// clock or notice still needs it.
func (s *Server) reviewRetention() time.Duration {
	return max(365*24*time.Hour, s.cfg.AccessReviewUnused+s.cfg.AccessReviewNotice+reviewMargin)
}

// runAccessReview sends the notices that are due, removes the grants whose
// notice has run its course, and sends the week's summary if it has not
// been sent. With ACCESS_REVIEW_UNUSED off it only sends the summary.
func (s *Server) runAccessReview(ctx context.Context) {
	now := s.now()
	if err := s.store.PruneAccessReview(ctx, now.Add(-s.reviewRetention())); err != nil {
		slog.Error("access review: pruning", "err", logErr(err))
	}
	var due []reviewGrant
	if err := s.store.PruneWorkspaceReview(ctx, now.Add(-s.reviewRetention())); err != nil {
		slog.Error("access review: pruning workspace use", "err", logErr(err))
	}
	if s.cfg.AccessReviewUnused > 0 {
		var err error
		if due, err = s.reviewGrants(ctx, now); err != nil {
			slog.Error("access review", "err", logErr(err))
			return
		}
		if err := s.reviewWorkspaceRoles(ctx, now); err != nil {
			slog.Error("access review", "err", logErr(err))
		}
	}
	s.sendAccessSummary(ctx, now, due)
}

// reviewGrants sends each notice that is due and removes each grant whose
// notice has run its course. It returns the grants that have had a notice
// and are still held, with their removal dates, for the summary.
func (s *Server) reviewGrants(ctx context.Context, now time.Time) ([]reviewGrant, error) {
	unused, lead := s.cfg.AccessReviewUnused, s.cfg.AccessReviewNotice
	as, err := s.store.ListRoleAssignments(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("reading assignments: %w", err)
	}
	uses, err := s.store.ListRoleUse(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading use: %w", err)
	}
	list, err := s.store.ListUnusedNotices(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading notices: %w", err)
	}
	type noticeKey struct {
		app, role, ref string
		basis          int64
	}
	sent := map[noticeKey]time.Time{}
	for _, n := range list {
		sent[noticeKey{n.App, n.Role, n.Ref, n.Basis.Unix()}] = n.SentAt
	}
	var pending, remove []reviewGrant
	for _, a := range as {
		if !s.reviewable(a) {
			continue
		}
		g := reviewGrant{a: a, start: s.grantStart(a, uses[store.RoleUseKey{Email: a.Ref, App: a.App}])}
		// The notice goes out lead before the grant falls due.
		if !unusedDue(g.start, now, unused-lead) {
			continue
		}
		// A grant that ends by itself before it would be removed is left to
		// end; its own reminder covers it.
		if !a.Until.IsZero() && !a.Until.After(g.start.Add(unused)) {
			continue
		}
		at, ok := sent[noticeKey{a.App, a.Role, a.Ref, g.start.Unix()}]
		if !ok {
			g.removeOn = latest(g.start.Add(unused), now.Add(lead))
			if s.sendUnusedNotice(ctx, g, now) {
				pending = append(pending, g)
			}
			continue
		}
		// The grant is removed only once its notice has run the whole
		// lead, however late the notice was sent.
		g.removeOn = latest(g.start.Add(unused), at.Add(lead))
		if now.Before(g.removeOn) {
			pending = append(pending, g)
			continue
		}
		remove = append(remove, g)
	}
	s.removeUnused(ctx, now, remove)
	return pending, nil
}

// removeUnused removes the grants, with an audit entry each under the
// access review's name, and drops the role cache so live sessions see the
// change at their next request. Each person's last use is read again first,
// so an admission since the run began keeps the grant, and the store removes
// a grant only while it is exactly as this run read it, so one given again,
// or removed and given anew, meanwhile is kept.
func (s *Server) removeUnused(ctx context.Context, now time.Time, gs []reviewGrant) {
	var take []store.RoleAssignment
	var events []store.AdminEvent
	for _, g := range gs {
		last, err := s.store.LastRoleUse(ctx, g.a.Ref, g.a.App)
		if err != nil {
			slog.Error("access review: reading use", "email", logValue(g.a.Ref), "err", logErr(err))
			continue
		}
		if !s.grantStart(g.a, last).Equal(g.start) {
			continue
		}
		take = append(take, g.a)
		events = append(events, store.AdminEvent{
			Actor: actorAccessReview, Action: store.AdminActionRoleTake, Target: g.a.App + ":" + g.a.Role,
			Detail: store.AssignPerson + " " + g.a.Ref, CreatedAt: now,
		})
	}
	if len(take) == 0 {
		return
	}
	removed, err := s.store.RemoveUnusedGrants(ctx, take, events)
	if err != nil {
		slog.Error("access review: removing unused roles", "count", len(take), "err", logErr(err))
		return
	}
	if len(removed) == 0 {
		return
	}
	s.forgetRoles()
	for _, a := range removed {
		slog.Info("access review: removed an unused role", "email", logValue(a.Ref), "app", logValue(a.App), "role", logValue(a.Role))
	}
}

// sendUnusedNotice emails the person about a grant due for removal, then
// records the notice, which the removal waits for. The notice is sent here,
// one at a time, rather than through the notice slots, which drop an email
// when full: a day on which many grants fall due (the first, 166 days after
// the upgrade) must not lose a notice. A notice that fails to send is not
// recorded, so the next run sends it again and the removal waits for it; a
// notice sent but not recorded is sent again the next day, which is the
// safer error. It reports whether the notice is recorded.
func (s *Server) sendUnusedNotice(ctx context.Context, g reviewGrant, now time.Time) bool {
	msg := s.unusedNoticeEmail(g.a, g.start, g.removeOn, now)
	sendCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := s.sender.Send(sendCtx, msg)
	cancel()
	if err != nil {
		slog.Error("access review: sending a notice", "email", logValue(g.a.Ref), "err", logErr(err))
		return false
	}
	if _, err := s.store.MarkUnusedNotice(ctx, store.UnusedNotice{App: g.a.App, Role: g.a.Role, Ref: g.a.Ref, Basis: g.start, SentAt: now}); err != nil {
		slog.Error("access review: recording a notice", "email", logValue(g.a.Ref), "err", logErr(err))
		return false
	}
	return true
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// unusedNoticeEmail is the notice to the person before an unused role is
// removed.
func (s *Server) unusedNoticeEmail(a store.RoleAssignment, start, removeOn, now time.Time) email.Message {
	app := s.appRoles.Apps[a.App]
	on := s.longDate(removeOn)
	days := int(now.Sub(start) / (24 * time.Hour))
	return s.personalNotice(a.Ref, fmt.Sprintf(msgUnusedSubject, app.Label, on),
		fmt.Sprintf(msgUnusedFirst, app.Label, days, roleLabel(app, a.Role), on),
		fmt.Sprintf(msgUnusedKeep, app.Label), msgUnusedAfter,
		fmt.Sprintf(msgUnusedOpen, app.Label), appURL(app), now)
}

// summaryWeek names the week now falls in, in the display timezone, so the
// summary is sent once a week (ISO weeks start on Monday).
func (s *Server) summaryWeek(now time.Time) string {
	y, w := now.In(s.tzloc()).ISOWeek()
	return fmt.Sprintf("%d-W%02d", y, w)
}

// sendAccessSummary sends the week's summary to every administrator, once a
// week. The week is recorded only once every administrator's summary has
// been built and at least one has been sent, so a summary that could not be
// built, or reached nobody, is tried again at the next run. An
// administrator whose copy failed while another's was sent is not sent it
// again, so nobody is sent the week's summary twice.
func (s *Server) sendAccessSummary(ctx context.Context, now time.Time, due []reviewGrant) {
	week := s.summaryWeek(now)
	done, err := s.store.AccessSummarySent(ctx, week)
	if err != nil {
		slog.Error("access review: reading the summary's week", "err", logErr(err))
		return
	}
	if done {
		return
	}
	var msgs []email.Message
	for _, to := range s.cfg.AdminEmails {
		msg, err := s.accessSummaryEmail(ctx, to, due, now)
		if err != nil {
			slog.Error("access review: building the summary", "err", logErr(err))
			return
		}
		msgs = append(msgs, msg)
	}
	sent := 0
	for _, msg := range msgs {
		sendCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		if err := s.sender.Send(sendCtx, msg); err != nil {
			slog.Error("access review: sending the summary", "to", logValue(msg.To), "err", logErr(err))
		} else {
			sent++
		}
		cancel()
	}
	if sent == 0 {
		return
	}
	if _, err := s.store.MarkAccessSummary(ctx, week, now); err != nil {
		slog.Error("access review: recording the summary", "err", logErr(err))
	}
}

// The summary's bounds: a section lists at most summaryRows rows, and a
// holders row names at most summaryHolders holders, each ended by a count
// of the rest.
const (
	summaryRows    = 50
	summaryHolders = 20
)

// accessSummaryEmail is the weekly summary: the roles the review removed in
// the last seven days, the roles due for removal, and who holds each app's
// roles.
func (s *Server) accessSummaryEmail(ctx context.Context, to string, due []reviewGrant, now time.Time) (email.Message, error) {
	world, err := s.loadRolesWorld(ctx)
	if err != nil {
		return email.Message{}, err
	}
	removed, err := s.store.ListAdminEventsBy(ctx, actorAccessReview, now.Add(-7*24*time.Hour))
	if err != nil {
		return email.Message{}, err
	}
	cells := func(c ...string) string { return strings.Join(c, msgSummaryCellJoin) }
	label := func(appName, role string) (string, string) {
		if a, ok := s.appRoles.Apps[appName]; ok {
			return a.Label, roleLabel(a, role)
		}
		return appName, role
	}
	var blocks []emailBlock
	var text strings.Builder
	section := func(lead, none, more string, lines []string) {
		if len(lines) == 0 {
			blocks = append(blocks, para(none))
			text.WriteString(none + "\n\n")
			return
		}
		if len(lines) > summaryRows {
			lines = append(lines[:summaryRows:summaryRows], fmt.Sprintf(more, len(lines)-summaryRows))
		}
		blocks = append(blocks, para(lead), emailBlock{Kind: blockList, Items: lines})
		text.WriteString(lead + "\n")
		for _, l := range lines {
			text.WriteString("- " + l + "\n")
		}
		text.WriteString("\n")
	}
	if s.cfg.AccessReviewUnused == 0 {
		blocks = append(blocks, para(msgSummaryOff))
		text.WriteString(msgSummaryOff + "\n\n")
	} else {
		var lines []string
		for _, e := range removed {
			if e.Action != store.AdminActionRoleTake {
				continue
			}
			appName, role, _ := strings.Cut(e.Target, ":")
			app, r := label(appName, role)
			lines = append(lines, cells(strings.TrimPrefix(e.Detail, store.AssignPerson+" "), app, r))
		}
		section(fmt.Sprintf(msgSummaryRemovedLead, int(s.cfg.AccessReviewUnused/(24*time.Hour))), msgSummaryRemovedNone, msgSummaryMoreRemoved, lines)
		sort.Slice(due, func(i, j int) bool { return due[i].removeOn.Before(due[j].removeOn) })
		lines = nil
		for _, g := range due {
			app, r := label(g.a.App, g.a.Role)
			lines = append(lines, cells(g.a.Ref, app, r, s.longDate(g.removeOn)))
		}
		section(msgSummaryDueLead, msgSummaryDueNone, msgSummaryMoreRows, lines)
	}
	section(msgSummaryHoldersLead, msgSummaryHoldersNone, msgSummaryMoreRows, s.holderLines(world, cells))
	link := s.cfg.PublicURL + "/admin/apps"
	blocks = append(blocks, button("", msgSummaryOpen, link))
	text.WriteString(msgSummaryOpen + ": " + link + "\n")
	subject := fmt.Sprintf(msgSummarySubject, s.longDate(now))
	return email.Message{To: to, Subject: subject, Text: text.String(),
		HTML: s.renderNoticeHTML(subject, blocks[0].Text, blocks, now)}, nil
}

// holderLines are the summary's rows of who holds each declared app's
// roles, in the manifest's order: a person by address, any other holder by
// the name the app's page gives it. A role nobody holds has no row.
func (s *Server) holderLines(world *rolesWorld, cells func(...string) string) []string {
	byRole := map[[2]string][]string{}
	for _, a := range world.as {
		k := [2]string{a.App, a.Role}
		who := a.Ref
		if a.Kind != store.AssignPerson {
			who = s.holderToken(world, a.Kind, a.Ref).Label
		}
		byRole[k] = append(byRole[k], who)
	}
	names := make([]string, 0, len(s.appRoles.Apps))
	for n := range s.appRoles.Apps {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		return s.appRoles.Apps[names[i]].Label < s.appRoles.Apps[names[j]].Label
	})
	var lines []string
	for _, n := range names {
		app := s.appRoles.Apps[n]
		for _, role := range app.RoleOrder {
			if who := byRole[[2]string{n, role}]; len(who) > 0 {
				if len(who) > summaryHolders {
					who = append(who[:summaryHolders:summaryHolders], fmt.Sprintf(msgSummaryMoreHolders, len(who)-summaryHolders))
				}
				lines = append(lines, cells(app.Label, roleLabel(app, role), strings.Join(who, msgSummaryHoldersJoin)))
			}
		}
	}
	return lines
}
