// The access review of the roles held in teams: a role a member has not
// used in its team for ACCESS_REVIEW_UNUSED is removed, after a notice,
// as a person's app-wide grant is (access_review.go). The clock runs for each
// (team, role, person): using one team keeps no role in another.

package server

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// teamNoticeKey names one notice: a role of a member of a team, on one
// start of its clock.
type teamNoticeKey struct {
	app, team, email, role string
	basis                  int64
}

// teamReviewable reports whether the review looks at r: a role of a @team
// app that the manifest declares and a person can hold.
func (s *Server) teamReviewable(r store.TeamRole) bool {
	a, ok := s.appRoles.Apps[r.App]
	if !ok || !a.Team || a.CardRole(r.Role) {
		return false
	}
	_, declared := a.Roles[r.Role]
	return declared
}

// teamRoleStart is when a team role's clock started: the latest of the
// day it was given, the review's first run and the member's last use of
// that team.
func (s *Server) teamRoleStart(r store.TeamRole, lastUse time.Time) time.Time {
	start := r.CreatedAt
	for _, t := range []time.Time{s.reviewSince, lastUse} {
		if t.After(start) {
			start = t
		}
	}
	return start
}

// reviewTeamRoles sends each notice that is due and removes each
// team role whose notice has run its course.
func (s *Server) reviewTeamRoles(ctx context.Context, now time.Time) error {
	unused, lead := s.cfg.AccessReviewUnused, s.cfg.AccessReviewNotice
	held, err := s.store.ListTeamRoles(ctx)
	if err != nil {
		return fmt.Errorf("reading team roles: %w", err)
	}
	members, err := s.store.ListTeamMembers(ctx)
	if err != nil {
		return fmt.Errorf("reading team members: %w", err)
	}
	uses, err := s.store.ListTeamUse(ctx)
	if err != nil {
		return fmt.Errorf("reading team use: %w", err)
	}
	list, err := s.store.ListTeamNotices(ctx)
	if err != nil {
		return fmt.Errorf("reading team notices: %w", err)
	}
	sent := map[teamNoticeKey]time.Time{}
	for _, n := range list {
		sent[teamNoticeKey{n.App, n.Team, n.Email, n.Role, n.Basis.Unix()}] = n.SentAt
	}
	until := map[store.TeamUseKey]time.Time{}
	for _, m := range members {
		until[store.TeamUseKey{App: m.App, Team: m.Team, Email: m.Email}] = m.Until
	}
	var take []store.TeamRole
	var events []store.AdminEvent
	for _, r := range held {
		if !s.teamReviewable(r) {
			continue
		}
		k := store.TeamUseKey{App: r.App, Team: r.Team, Email: r.Email}
		start := s.teamRoleStart(r, uses[k])
		if !unusedDue(start, now, unused-lead) {
			continue
		}
		// A membership that ends by itself before the role would be removed
		// is left to end.
		if end := until[k]; !end.IsZero() && !end.After(start.Add(unused)) {
			continue
		}
		at, ok := sent[teamNoticeKey{r.App, r.Team, r.Email, r.Role, start.Unix()}]
		if !ok {
			s.sendTeamNotice(ctx, r, start, latest(start.Add(unused), now.Add(lead)), now)
			continue
		}
		if now.Before(latest(start.Add(unused), at.Add(lead))) {
			continue
		}
		take = append(take, r)
		events = append(events, store.AdminEvent{
			Actor: actorAccessReview, Action: store.AdminActionTeamRoleTake, Target: r.App + ":" + r.Team,
			Detail: r.Role + " " + r.Email, CreatedAt: now,
		})
	}
	if len(take) == 0 {
		return nil
	}
	removed, err := s.store.RemoveUnusedTeamRoles(ctx, take, events)
	if err != nil {
		return fmt.Errorf("removing unused team roles: %w", err)
	}
	if len(removed) > 0 {
		s.forgetRoles()
	}
	for _, r := range removed {
		slog.Info("access review: removed an unused team role", "email", logValue(r.Email), "app", logValue(r.App), "role", logValue(r.Role))
	}
	return nil
}

// sendTeamNotice emails the member about a team role due for
// removal, then records the notice, which the removal waits for.
func (s *Server) sendTeamNotice(ctx context.Context, r store.TeamRole, start, removeOn, now time.Time) {
	a := s.appRoles.Apps[r.App]
	name := r.Team
	if spaces, err := s.store.ListTeams(ctx); err == nil {
		for _, w := range spaces {
			if w.App == r.App && w.ID == r.Team {
				name = w.Name
			}
		}
	}
	on := s.longDate(removeOn)
	days := int(now.Sub(start) / (24 * time.Hour))
	msg := s.personalNotice(r.Email, fmt.Sprintf(msgUnusedSubject, a.Label, on),
		fmt.Sprintf(msgUnusedFirst, a.Label, days, fmt.Sprintf(msgTeamRoleIn, roleLabel(a, r.Role), name), on),
		fmt.Sprintf(msgUnusedKeep, a.Label), msgUnusedAfter,
		fmt.Sprintf(msgUnusedOpen, a.Label), appURL(a), now)
	sendCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := s.sender.Send(sendCtx, msg)
	cancel()
	if err != nil {
		slog.Error("access review: sending a team notice", "email", logValue(r.Email), "err", logErr(err))
		return
	}
	if _, err := s.store.MarkTeamNotice(ctx, store.TeamNotice{App: r.App, Team: r.Team, Email: r.Email, Role: r.Role, Basis: start, SentAt: now}); err != nil {
		slog.Error("access review: recording a team notice", "email", logValue(r.Email), "err", logErr(err))
	}
}
