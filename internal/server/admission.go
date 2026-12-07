// The admission step of /verify: gathering what policy.Decide reads, and
// carrying out its decision.

package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/policy"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// guardOf is what the guard asked, from the headers it set. Every guard
// deletes a client's copies first, so each value is the guard's own.
func guardOf(r *http.Request) policy.Guard {
	return policy.Guard{
		Named:      wantsRoles(r),
		App:        strings.TrimSpace(r.Header.Get(headerApp)),
		Role:       strings.TrimSpace(r.Header.Get(headerRole)),
		Person:     requiresPerson(r),
		Host:       forwardedHost(r),
		DotSegment: hasDotSegment(r.Header.Get("X-Forwarded-Uri")),
		OlderGuard: r.Header.Get("X-Auth-Policy") != "",
	}
}

// decisionInput gathers what policy.Decide reads for r: id is the session,
// already renewed when renewed is set, or nil for a request with none, and
// unavailable is set while the role data cannot be decided from
// (rolesUnavailable). A request with no session at a guard that names no
// app, or asks for a person, is sent to sign in whatever the role data
// holds, so the role data is not read for it.
func (s *Server) decisionInput(r *http.Request, id *session.Identity, renewed bool, unavailable bool) policy.Input {
	g := guardOf(r)
	rd := policy.Reader{Kind: policy.NoSession, Addr: clientAddr(r)}
	in := policy.Input{Now: s.now(), RoleDataUnavailable: unavailable, Guard: g, Reader: rd, Manifest: s.appRoles}
	if id == nil && (!g.Named || g.Person) {
		return in
	}
	st := s.roleData(r.Context())
	if id != nil {
		rd.Email, rd.Groups, rd.Renewed = id.Email, id.Groups, renewed
		switch id.Kind {
		case "":
			rd.Kind = policy.Staff
		case session.KindMember:
			rd.Kind = policy.Member
		case session.KindGuest:
			rd.Kind = policy.Guest
		case session.KindBreakGlass:
			rd.Kind = policy.Card
			if c, ok := st.cards[id.Card]; ok {
				rd.Card = &policy.CardState{App: c.App, Role: c.Role, Active: c.Status == store.BreakGlassActive}
			}
		case session.KindSmoke:
			rd.Kind = policy.Smoke
		default:
			// A kind this switch does not map is refused at every guard,
			// never taken for a request with no session.
			rd.Kind = policy.Unknown
		}
	}
	in.Reader = rd
	in.Grants = policy.Grants{
		Assignments: st.assignments,
		Domains:     st.domains,
		Networks:    s.cfg.NetworkRanges,
		StaffOnly:   st.staffOnly,
	}
	// A @tenant app is decided by its workspaces alone; the session's
	// choice is read only when there is one to make.
	if ap := s.appRoles.Apps[g.App]; ap != nil && ap.Tenant {
		in.Workspaces = st.ws
		in.Chosen = s.workspaceChoice(r.Context(), id, ap, st.ws, in.Now)
	}
	return in
}

// admitSession decides the admission step for a session that has been looked
// up and renewed (renewed is set when this request renewed it), once verify
// has found the role data available, and carries
// the decision out. A refusal by role that a fresh read of the person's
// groups could change re-reads them once, in case an administrator has just
// added them to a list: when they have changed, the session is renewed with
// them and decided a second time.
func (s *Server) admitSession(w http.ResponseWriter, r *http.Request, id *session.Identity, now time.Time, renewed bool) {
	d := policy.Decide(s.decisionInput(r, id, renewed, false))
	// A guest's or member's groups without the lists that have become staff
	// only, which the recheck compares.
	id.Groups = d.Groups
	if d.MayRecheck && !s.groupRecheck.fresh(id.Email, id.Groups, now) {
		gen := s.groupRecheck.generation()
		current, ok := s.currentGroups(r, id)
		switch {
		case !ok:
		case current == id.Groups:
			s.groupRecheck.confirm(id.Email, id.Groups, now, gen)
		default:
			var groups *string
			if current != "" {
				groups = &current
			}
			if !s.renewSessionWith(w, r, id, now, groups) {
				return
			}
			d = policy.Decide(s.decisionInput(r, id, true, false))
		}
	}
	s.carryOut(w, r, id, d, now)
}

// carryOut answers a decision: it logs the refusals in order, notes the
// reason for the decision log, and admits, refuses or answers 503. id is nil
// for a request with no session. A request with no session sent to sign in
// is answered by verify itself.
func (s *Server) carryOut(w http.ResponseWriter, r *http.Request, id *session.Identity, d policy.Decision, now time.Time) {
	s.logRefusals(r, id, d)
	noteReason(w, d.Reason)
	switch d.Outcome {
	case policy.Allow:
		if d.Reader == policy.ReaderNetwork {
			// No identity: the app sees an empty Remote-User and the roles
			// the network holds.
			s.admit(w, d.App, "", strings.Join(d.Roles, ","), d.Reader, "", s.now())
			return
		}
		s.access.record(r.Context(), id.Email, r.Header.Get("X-Forwarded-Host"), id.Kind, now)
		// A person's admission keeps their roles in the app from being
		// removed as unused (access_review.go). Any admission counts, not
		// only one their own grant made: the review then errs towards
		// keeping a role. A guest counts only while holding a grant in the
		// app given to their address.
		tenant := s.tenantFor(d, id)
		switch {
		case d.Tenant != "":
			// A workspace's roles are reviewed per workspace.
			s.recordWorkspaceUse(r.Context(), d.App, d.Tenant, id.Email, now)
		case personSession(id):
			s.roleUse.record(r.Context(), id.Email, d.App, now, nil)
		case id.Kind == session.KindGuest:
			s.roleUse.record(r.Context(), id.Email, d.App, now, func() bool { return s.holdsPersonGrant(r.Context(), id.Email, d.App, now) })
		}
		s.admit(w, d.App, d.User, strings.Join(d.Roles, ","), d.Reader, tenant, now)
	case policy.ChooseWorkspace:
		s.redirectToChoice(w, r, d.App)
	case policy.Unavailable:

		s.renderUnavailable(w, s.reconstructOriginalURL(r))
	case policy.DeniedPersonOnly:
		s.redirectToDeniedPerson(w, r)
	default:
		s.redirectToDenied(w, r)
	}
}

// logRefusals writes a decision's refusal log lines (ASVS V16.3.2). Each is
// bounded, since every request through a guard can reach it. The path
// itself is never logged; it may carry an app's token.
func (s *Server) logRefusals(r *http.Request, id *session.Identity, d policy.Decision) {
	host := r.Header.Get("X-Forwarded-Host")
	for _, f := range d.Refusals {
		switch f.Kind {
		case policy.RefusedNoApp:
			s.logRefusal(refusedGuard, r, "a guard that names no app", "host", host)
		case policy.RefusedPersonOnly:
			s.logRefusal(refusedRole, r, "a card at a guard that admits only a person", "card", id.Email, "host", host)
		case policy.RefusedGuard:
			kind := refusedGuard
			if f.Problem == policy.ProblemDotSegment {
				kind = refusedDots
			}
			s.logRefusal(kind, r, "a guard the app roles manifest does not allow", "app", d.App, "role", d.Role, "host", host, "problem", f.Problem)
		case policy.RefusedRole:
			s.logRefusal(refusedRole, r, "the reader holds no role in the app that admits them", "reader", readerKind(id), "email", id.Email, "app", d.App, "role", d.Role, "host", host)
		}
	}
}
