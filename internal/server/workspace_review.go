// The access review of the roles held in workspaces: a role a member has not
// used in its workspace for ACCESS_REVIEW_UNUSED is removed, after a notice,
// as a person's app-wide grant is (access_review.go). The clock runs for each
// (workspace, role, person): using one workspace keeps no role in another.

package server

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// wsNoticeKey names one notice: a role of a member of a workspace, on one
// start of its clock.
type wsNoticeKey struct {
	app, ws, email, role string
	basis                int64
}

// wsReviewable reports whether the review looks at r: a role of a @tenant
// app that the manifest declares and a person can hold.
func (s *Server) wsReviewable(r store.WorkspaceRole) bool {
	a, ok := s.appRoles.Apps[r.App]
	if !ok || !a.Tenant || a.CardRole(r.Role) {
		return false
	}
	_, declared := a.Roles[r.Role]
	return declared
}

// wsRoleStart is when a workspace role's clock started: the latest of the
// day it was given, the review's first run and the member's last use of
// that workspace.
func (s *Server) wsRoleStart(r store.WorkspaceRole, lastUse time.Time) time.Time {
	start := r.CreatedAt
	for _, t := range []time.Time{s.reviewSince, lastUse} {
		if t.After(start) {
			start = t
		}
	}
	return start
}

// reviewWorkspaceRoles sends each notice that is due and removes each
// workspace role whose notice has run its course.
func (s *Server) reviewWorkspaceRoles(ctx context.Context, now time.Time) error {
	unused, lead := s.cfg.AccessReviewUnused, s.cfg.AccessReviewNotice
	held, err := s.store.ListWorkspaceRoles(ctx)
	if err != nil {
		return fmt.Errorf("reading workspace roles: %w", err)
	}
	members, err := s.store.ListWorkspaceMembers(ctx)
	if err != nil {
		return fmt.Errorf("reading workspace members: %w", err)
	}
	uses, err := s.store.ListWorkspaceUse(ctx)
	if err != nil {
		return fmt.Errorf("reading workspace use: %w", err)
	}
	list, err := s.store.ListWorkspaceNotices(ctx)
	if err != nil {
		return fmt.Errorf("reading workspace notices: %w", err)
	}
	sent := map[wsNoticeKey]time.Time{}
	for _, n := range list {
		sent[wsNoticeKey{n.App, n.Workspace, n.Email, n.Role, n.Basis.Unix()}] = n.SentAt
	}
	until := map[store.WorkspaceUseKey]time.Time{}
	for _, m := range members {
		until[store.WorkspaceUseKey{App: m.App, Workspace: m.Workspace, Email: m.Email}] = m.Until
	}
	var take []store.WorkspaceRole
	var events []store.AdminEvent
	for _, r := range held {
		if !s.wsReviewable(r) {
			continue
		}
		k := store.WorkspaceUseKey{App: r.App, Workspace: r.Workspace, Email: r.Email}
		start := s.wsRoleStart(r, uses[k])
		if !unusedDue(start, now, unused-lead) {
			continue
		}
		// A membership that ends by itself before the role would be removed
		// is left to end.
		if end := until[k]; !end.IsZero() && !end.After(start.Add(unused)) {
			continue
		}
		at, ok := sent[wsNoticeKey{r.App, r.Workspace, r.Email, r.Role, start.Unix()}]
		if !ok {
			s.sendWorkspaceNotice(ctx, r, start, latest(start.Add(unused), now.Add(lead)), now)
			continue
		}
		if now.Before(latest(start.Add(unused), at.Add(lead))) {
			continue
		}
		take = append(take, r)
		events = append(events, store.AdminEvent{
			Actor: actorAccessReview, Action: store.AdminActionWorkspaceRoleTake, Target: r.App + ":" + r.Workspace,
			Detail: r.Role + " " + r.Email, CreatedAt: now,
		})
	}
	if len(take) == 0 {
		return nil
	}
	removed, err := s.store.RemoveUnusedWorkspaceRoles(ctx, take, events)
	if err != nil {
		return fmt.Errorf("removing unused workspace roles: %w", err)
	}
	if len(removed) > 0 {
		s.forgetRoles()
	}
	for _, r := range removed {
		slog.Info("access review: removed an unused workspace role", "email", logValue(r.Email), "app", logValue(r.App), "role", logValue(r.Role))
	}
	return nil
}

// sendWorkspaceNotice emails the member about a workspace role due for
// removal, then records the notice, which the removal waits for.
func (s *Server) sendWorkspaceNotice(ctx context.Context, r store.WorkspaceRole, start, removeOn, now time.Time) {
	a := s.appRoles.Apps[r.App]
	name := r.Workspace
	if spaces, err := s.store.ListWorkspaces(ctx); err == nil {
		for _, w := range spaces {
			if w.App == r.App && w.ID == r.Workspace {
				name = w.Name
			}
		}
	}
	on := s.longDate(removeOn)
	days := int(now.Sub(start) / (24 * time.Hour))
	msg := s.personalNotice(r.Email, fmt.Sprintf(msgUnusedSubject, a.Label, on),
		fmt.Sprintf(msgUnusedFirst, a.Label, days, fmt.Sprintf(msgWsRoleIn, roleLabel(a, r.Role), name), on),
		fmt.Sprintf(msgUnusedKeep, a.Label), msgUnusedAfter,
		fmt.Sprintf(msgUnusedOpen, a.Label), appURL(a), now)
	sendCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err := s.sender.Send(sendCtx, msg)
	cancel()
	if err != nil {
		slog.Error("access review: sending a workspace notice", "email", logValue(r.Email), "err", logErr(err))
		return
	}
	if _, err := s.store.MarkWorkspaceNotice(ctx, store.WorkspaceNotice{App: r.App, Workspace: r.Workspace, Email: r.Email, Role: r.Role, Basis: start, SentAt: now}); err != nil {
		slog.Error("access review: recording a workspace notice", "email", logValue(r.Email), "err", logErr(err))
	}
}
