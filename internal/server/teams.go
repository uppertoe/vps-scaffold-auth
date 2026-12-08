// Teams of a @team app (roles.App.Team): the isolated accounts a
// person may hold in one app.
//
// A team belongs to one app, and its ID is the signed note's team
// claim. Only gateway administrators make teams and add people to them,
// on the app's admin page, behind the admin step; each change is recorded in
// the admin audit and emailed to the other administrators. Roles are given
// within one team, to one member, and nothing app-wide gives a role in
// a @team app (roles.Held, giveRefusal, inviteRole).
//
// At /verify, a person who is a current member of one team of the app
// is admitted within it; one who is a member of several chooses on the
// choice page (/team), and the choice is kept for the session, server
// side, and checked against their memberships at every request. The note
// then carries that team and that team's roles
// alone (policy.Decide, teamFor). Someone who is a member of none is
// refused.

package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/uppertoe/vps-scaffold-auth/internal/assertion"
	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// teamPath is the choice page.
const teamPath = "/team"

// maxTeamName is the longest team name, in characters.
const maxTeamName = 80

// teamPerson reports whether a session is a person's own sign-in, the
// only kind a team admits: staff, a member or a guest. A card, the
// deploy check and an unknown kind never are.
func teamPerson(id *session.Identity) bool {
	return id != nil && (id.Kind == "" || id.Kind == session.KindMember || id.Kind == session.KindGuest)
}

// loadTeams reads the team grants for the role data.
func (s *Server) loadTeams(ctx context.Context) (roles.Teams, error) {
	spaces, err := s.store.ListTeams(ctx)
	if err != nil {
		return roles.Teams{}, err
	}
	members, err := s.store.ListTeamMembers(ctx)
	if err != nil {
		return roles.Teams{}, err
	}
	held, err := s.store.ListTeamRoles(ctx)
	if err != nil {
		return roles.Teams{}, err
	}
	return roles.Teams{Spaces: spaces, Members: members, Roles: held}, nil
}

// teamChoice is the team the session has chosen in app a, for
// the decision, or "" for none. A choice of a team the person is not a
// current member of (removed, ended or retired) is forgotten here, however
// many memberships are left, so that a membership given back or extended
// later never takes it up again without its being made again. Only a
// person who is a current member of more than one of the app's teams
// has a choice to make; with one, there is nothing to choose. A failed read
// is no choice, which sends the person to choose.
func (s *Server) teamChoice(ctx context.Context, id *session.Identity, a *roles.App, team roles.Teams, now time.Time) string {
	if !teamPerson(id) || id.SID == 0 {
		return ""
	}
	chosen, err := s.store.TeamChoice(ctx, id.SID, a.Name)
	if err != nil {
		slog.Error("teams: reading a session's choice", "app", logValue(a.Name), "err", logErr(err))
		return ""
	}
	mine := team.MemberOf(a, id.Email, now)
	if chosen != "" && !slices.Contains(mine, chosen) {
		if err := s.store.ClearTeamChoice(ctx, id.SID, a.Name); err != nil {
			slog.Error("teams: forgetting a choice", "app", logValue(a.Name), "err", logErr(err))
		}
		return ""
	}
	if len(mine) < 2 {
		return ""
	}
	return chosen
}

// redirectToChoice sends a person who must choose a team to the choice
// page, carrying the address they were going to.
func (s *Server) redirectToChoice(w http.ResponseWriter, r *http.Request, app string) {
	noteReason(w, reasonNoAccess)
	rd := authz.SafeRedirect(s.reconstructOriginalURL(r), s.cfg.Domain, s.cfg.DefaultRedirect)
	http.Redirect(w, r, s.choiceURL(app, rd), http.StatusFound)
}

func (s *Server) choiceURL(app, rd string) string {
	q := url.Values{"app": {app}}
	if rd != "" {
		q.Set("rd", rd)
	}
	return s.cfg.PublicURL + teamPath + "?" + q.Encode()
}

// teamUseLog records, off the database for all but one request a day,
// when each person was last admitted to each team, for the access
// review's clock (as roleUseLog does for each app).
type teamUseLog struct {
	mu   sync.Mutex
	day  int64
	seen map[store.TeamUseKey]struct{}
}

func (s *Server) recordTeamUse(ctx context.Context, app, team, email string, now time.Time) {
	l := &s.teamUse
	k := store.TeamUseKey{App: app, Team: team, Email: strings.ToLower(email)}
	day := now.Unix() / 86400
	l.mu.Lock()
	if day != l.day || l.seen == nil {
		l.day, l.seen = day, map[store.TeamUseKey]struct{}{}
	}
	if _, ok := l.seen[k]; ok {
		l.mu.Unlock()
		return
	}
	l.seen[k] = struct{}{}
	l.mu.Unlock()
	if err := s.store.RecordTeamUse(ctx, app, team, k.Email, now); err != nil {
		slog.Error("record team use", "app", logValue(app), "err", logErr(err))
		l.mu.Lock()
		if l.day == day {
			delete(l.seen, k)
		}
		l.mu.Unlock()
	}
}

// warnTeams says at start what the operator should know: an app whose
// teams are kept although the manifest no longer opts it in (nothing
// is sent for it), and a @team app while the gateway has no signing key
// (the team is carried only in the notes). Only apps and counts are
// logged, never a team or an address.
func (s *Server) warnTeams(ctx context.Context, logf func(string, ...any)) {
	spaces, err := s.store.ListTeams(ctx)
	if err != nil {
		slog.Error("teams: reading teams for the start-up check", "err", logErr(err))
		return
	}
	kept := map[string]int{}
	for _, w := range spaces {
		if w.RetiredAt.IsZero() && !s.appRoles.Team(w.App) {
			kept[w.App]++
		}
	}
	for _, app := range sortedSetKeys(kept) {
		logf("WARNING: teams: %s has %d %s, but the manifest does not declare @team for it, so its teams are kept and no team is sent for it", app, kept[app], pluralWord(kept[app], "team", "teams"))
	}
	if s.signer == nil && s.mldsa == nil {
		for _, a := range s.appRoles.Sorted() {
			if a.Team {
				logf("WARNING: teams: %s declares @team, but the gateway has no signing key, so no note carries its team and the app cannot tell its teams apart", a.Name)
			}
		}
	}
}

func sortedSetKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// --- The choice page ---

// teamView is the choice page.
type teamView struct {
	App, Lead, Redirect string
	Current             *teamOption
	Options             []teamOption
	ReturnHref          string
	Labels              map[string]string
}

type teamOption struct{ ID, Name string }

// teamApp is the @team app the choice page names, or nil.
func (s *Server) teamApp(name string) *roles.App {
	a, ok := s.appRoles.Apps[name]
	if !ok || !a.Team {
		return nil
	}
	return a
}

// choiceReturn is where the choice page returns to: rd when it is an
// address on one of the app's hosts, or else the app's own address.
func (s *Server) choiceReturn(a *roles.App, rd string) string {
	safe := authz.SafeRedirect(rd, s.cfg.Domain, "")
	if u, err := url.Parse(safe); safe != "" && err == nil && a.ServesHost(strings.ToLower(u.Hostname())) {
		return safe
	}
	return appURL(a)
}

// teamNames maps each of app's teams to its name.
func teamNames(team roles.Teams, app string) map[string]string {
	out := map[string]string{}
	for _, w := range team.Spaces {
		if w.App == app {
			out[w.ID] = w.Name
		}
	}
	return out
}

// handleTeam shows the choice page: the teams of the app the
// person is a current member of, the one this session has chosen marked.
// A GET changes nothing.
func (s *Server) handleTeam(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	q := r.URL.Query()
	rd := q.Get("rd")
	id, ok := s.readSession(r, now)
	if !ok || !teamPerson(id) {
		http.Redirect(w, r, s.loginURL(s.choiceURL(q.Get("app"), rd)), http.StatusFound)
		return
	}
	st, fresh := s.roleDataFresh(r.Context())
	if !fresh {
		s.renderUnavailable(w, s.choiceURL(q.Get("app"), rd))
		return
	}
	// An app that does not use teams, an unknown name and an app the
	// person is a member of no team of get the same answer, which
	// names no app, so the page cannot be used to learn which apps use
	// teams.
	a := s.teamApp(q.Get("app"))
	var mine []string
	if a != nil {
		mine = st.team.MemberOf(a, id.Email, now)
	}
	if len(mine) == 0 {
		s.render(w, http.StatusForbidden, "message", pageData{Title: msgTeamNoneTitle, Message: msgTeamNone, LinkHref: s.cfg.PublicURL + "/welcome", LinkText: msgTeamBack})
		return
	}
	csrf, err := s.sessions.EnsureCSRF(w, r, csrfTTL, now)
	if err != nil {
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
		return
	}
	back := s.choiceReturn(a, rd)
	names := teamNames(st.team, a.Name)
	chosen := ""
	if len(mine) == 1 {
		chosen = mine[0]
	} else if c, err := s.store.TeamChoice(r.Context(), id.SID, a.Name); err == nil && slices.Contains(mine, c) {
		chosen = c
	}
	v := &teamView{App: a.Name, Redirect: back, Lead: fmt.Sprintf(msgTeamChooseLead, a.Label),
		Labels: map[string]string{"Current": msgTeamCurrentLabel, "Open": msgTeamOpenButton}}
	if len(mine) == 1 {
		v.Lead = fmt.Sprintf(msgTeamOneLead, a.Label)
	}
	for _, team := range mine {
		o := teamOption{ID: team, Name: names[team]}
		if team == chosen {
			v.Current = &o
			continue
		}
		v.Options = append(v.Options, o)
	}
	if v.Current != nil {
		v.ReturnHref = back
		v.Labels["Return"] = fmt.Sprintf(msgTeamReturn, a.Label)
	}
	s.render(w, http.StatusOK, "team", pageData{Title: msgTeamChooseTitle, CSRF: csrf, Team: v})
}

// handleTeamChoose records the session's choice of team: a
// same-origin post with the form token, of a team of the app that the
// person is a current member of. Anything else changes nothing.
func (s *Server) handleTeamChoose(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	id, ok := s.readSession(r, now)
	if !ok || !teamPerson(id) {
		http.Redirect(w, r, s.loginURL(""), http.StatusFound)
		return
	}
	appName, rd := r.PostFormValue("app"), r.PostFormValue("rd")
	if !s.sameOrigin(r) || !s.sessions.VerifyCSRF(r, r.PostFormValue("csrf"), now) {
		if !s.sameOrigin(r) {
			s.logCrossOrigin(refusedAdminOrigin, r)
		} else {
			s.logRefusal(refusedAdminFormToken, r, "the form token is missing, expired or not this session's", "route", route(r))
		}
		s.render(w, http.StatusForbidden, "message", pageData{Title: msgTeamRefusedTitle, Message: msgTeamExpired, LinkHref: s.choiceURL(appName, rd), LinkText: msgTeamBack})
		return
	}
	st, fresh := s.roleDataFresh(r.Context())
	if !fresh {
		s.renderUnavailable(w, s.choiceURL(appName, rd))
		return
	}
	// A choice in an app that does not use teams gets the same answer
	// as a choice of a team the person is not a member of.
	a, team := s.teamApp(appName), r.PostFormValue("team")
	if a == nil || !slices.Contains(st.team.MemberOf(a, id.Email, now), team) {
		s.logRefusal(refusedRole, r, "a choice of a team the person is not a member of", "email", id.Email, "app", appName)
		s.render(w, http.StatusForbidden, "message", pageData{Title: msgTeamRefusedTitle, Message: msgTeamRefused, LinkHref: s.choiceURL(appName, rd), LinkText: msgTeamBack})
		return
	}
	if err := s.store.SetTeamChoice(r.Context(), id.SID, a.Name, team); err != nil {
		slog.Error("teams: recording a choice", "app", logValue(a.Name), "err", logErr(err))
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
		return
	}
	http.Redirect(w, r, s.choiceReturn(a, rd), http.StatusSeeOther)
}

// --- The admin page's Teams section ---

// teamSectionView is the Teams section of a @team app's page.
type teamSectionView struct {
	Heading, Note, None string
	NoMembers           string
	Spaces              []teamSpaceView
	Retired             string
	Roles               []roleOption
	Left                []orphanRow
	LeftHead, LeftNote  string
	Today               string
	Labels              map[string]string
}

type teamSpaceView struct {
	ID, Name         string
	Members          []teamMemberView
	Asking           bool
	AskText          string
	RetireHref, Keep string
}

type teamMemberView struct {
	Email, Until string
	NoEnd        bool
	Held, Others []roleOption
}

// teamSection is the Teams section of app a's page, from the
// role data in w; retire is the team whose retirement is being
// confirmed, if any.
func (s *Server) teamSection(ctx context.Context, w *rolesWorld, a *roles.App, retire string) (*teamSectionView, error) {
	team, err := s.loadTeams(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	v := &teamSectionView{
		Heading: msgTeamAdminHeading, Note: fmt.Sprintf(msgTeamAdminNote, a.Label),
		None: fmt.Sprintf(msgTeamAdminNone, a.Label), NoMembers: msgTeamAdminNoMembers,
		LeftHead: msgTeamAdminLeftHead, LeftNote: fmt.Sprintf(msgTeamAdminLeftNote, a.Label),
		Today: now.In(s.tzloc()).Format("2006-01-02"),
		Labels: map[string]string{
			"ID": msgTeamAdminIDLabel, "IDHint": msgTeamAdminIDHint, "Name": msgTeamAdminNameLabel, "Create": msgTeamAdminCreate,
			"Member": msgTeamAdminMember, "Roles": msgTeamAdminRoles, "Until": msgTeamAdminUntil, "NoRoles": msgTeamAdminNoRoles,
			"AddLabel": msgTeamAdminAddLabel, "AddUntil": msgTeamAdminAddUntil, "Add": msgTeamAdminAdd, "Remove": msgTeamAdminRemove,
			"Give": msgTeamAdminGive, "Take": msgTeamAdminTake, "Retire": msgTeamAdminRetire, "RetireYes": msgTeamAdminRetireYes,
		},
	}
	for _, role := range a.RoleOrder {
		if !a.CardRole(role) {
			v.Roles = append(v.Roles, roleOption{Role: role, Label: a.Roles[role]})
		}
	}
	var retired []string
	for _, sp := range team.Spaces {
		if sp.App != a.Name {
			continue
		}
		if !sp.RetiredAt.IsZero() {
			retired = append(retired, sp.ID)
			continue
		}
		sv := teamSpaceView{ID: sp.ID, Name: sp.Name,
			RetireHref: "/admin/apps/" + url.PathEscape(a.Name) + "?retire=" + url.QueryEscape(sp.ID) + "#team-" + sp.ID}
		if retire == sp.ID {
			sv.Asking, sv.AskText, sv.Keep = true, fmt.Sprintf(msgTeamAdminRetireAsk, sp.Name), msgTeamAdminRetireKeep
		}
		for _, m := range team.Members {
			if m.App != a.Name || m.Team != sp.ID {
				continue
			}
			mv := teamMemberView{Email: m.Email, Until: msgTeamAdminNoEnd, NoEnd: m.Until.IsZero()}
			if !m.Until.IsZero() {
				mv.Until = s.day(m.Until.Add(-time.Second))
				if !now.Before(m.Until) {
					mv.Until = fmt.Sprintf(msgPersonEnded, mv.Until)
				}
			}
			held := map[string]bool{}
			for _, r := range team.Roles {
				if r.App == a.Name && r.Team == sp.ID && r.Email == m.Email {
					held[r.Role] = true
				}
			}
			for _, o := range v.Roles {
				if held[o.Role] {
					mv.Held = append(mv.Held, o)
				} else {
					mv.Others = append(mv.Others, o)
				}
			}
			sv.Members = append(sv.Members, mv)
		}
		v.Spaces = append(v.Spaces, sv)
	}
	if len(retired) > 0 {
		v.Retired = msgTeamAdminRetired + " " + strings.Join(retired, ", ")
	}
	// Every app-wide grant of a declared role gives nothing in a @team
	// app; each is listed for removal. A grant of a role the manifest does
	// not declare is a leftover the page lists already.
	for _, as := range w.as {
		if as.App != a.Name {
			continue
		}
		if _, declared := a.Roles[as.Role]; !declared {
			continue
		}
		o := orphanRow{Role: roleLabel(a, as.Role), Value: as.Role + "|" + as.Kind + "|" + as.Ref}
		if as.Kind == store.AssignPerson {
			o.Person = as.Ref
		} else {
			o.Token = s.holderToken(w, as.Kind, as.Ref)
		}
		v.Left = append(v.Left, o)
	}
	return v, nil
}

// teamChange is one team change an administrator posts: the app, the
// team named in the path, and the page to return to.
type teamChange struct {
	a     *roles.App
	team  string
	actor string
}

// teamChangeOf checks a team change's post: the form token from the
// gateway's own page, and an app the manifest opts into teams. It
// answers the refusal itself and reports false.
func (s *Server) teamChangeOf(w http.ResponseWriter, r *http.Request) (teamChange, bool) {
	if !s.checkCSRF(w, r) {
		return teamChange{}, false
	}
	a, ok := s.appFromPath(w, r)
	if !ok {
		return teamChange{}, false
	}
	if !a.Team || s.isRemoved(a) {
		s.renderApp(w, r, http.StatusBadRequest, a, nil, nil, fmt.Sprintf(msgTeamNotTeam, a.Label))
		return teamChange{}, false
	}
	return teamChange{a: a, team: r.PathValue("team"), actor: s.adminActor(r)}, true
}

// teamEvent is the admin audit's record of a team change.
func (s *Server) teamEvent(r *http.Request, c teamChange, action, detail string) store.AdminEvent {
	return store.AdminEvent{Actor: c.actor, Action: action, Target: c.a.Name + ":" + c.team, Detail: detail,
		ClientIP: clientIP(r), UserAgent: clampUserAgent(r.UserAgent()), CreatedAt: s.now()}
}

// teamDone drops the role cache, so the change applies at the next request,
// emails the other administrators, and returns to the app's page.
func (s *Server) teamDone(w http.ResponseWriter, r *http.Request, c teamChange, notice, line string) {
	s.forgetRoles()
	s.emailOtherAdmins(c.actor, fmt.Sprintf(msgTeamChangeSubject, c.a.Label), []string{line})
	s.redirectDone(w, r, "/admin/apps/"+url.PathEscape(c.a.Name), notice, "")
}

// liveSpace returns the team c names when it is in use.
func (s *Server) liveSpace(ctx context.Context, c teamChange) (store.Team, bool, error) {
	spaces, err := s.store.ListTeams(ctx)
	if err != nil {
		return store.Team{}, false, err
	}
	for _, sp := range spaces {
		if sp.App == c.a.Name && sp.ID == c.team && sp.RetiredAt.IsZero() {
			return sp, true, nil
		}
	}
	return store.Team{}, false, nil
}

// handleTeamCreate makes a team. Its ID must be a valid team
// claim (assertion.ValidTeam) that the app has never used.
func (s *Server) handleTeamCreate(w http.ResponseWriter, r *http.Request) {
	c, ok := s.teamChangeOf(w, r)
	if !ok {
		return
	}
	c.team = strings.TrimSpace(r.PostFormValue("id"))
	name := strings.TrimSpace(r.PostFormValue("name"))
	switch {
	case !assertion.ValidTeam(c.team):
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamBadID)
		return
	case name == "" || utf8.RuneCountInString(name) > maxTeamName || !validNoteText(name):
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamNoName)
		return
	}
	err := s.store.CreateTeam(r.Context(), store.Team{App: c.a.Name, ID: c.team, Name: name, CreatedBy: c.actor, CreatedAt: s.now()},
		s.teamEvent(r, c, store.AdminActionTeamCreate, name))
	switch {
	case err == store.ErrTeamExists:
		s.renderApp(w, r, http.StatusConflict, c.a, nil, nil, fmt.Sprintf(msgTeamIDUsed, c.a.Label, c.team))
		return
	case err != nil:
		s.adminError(w, r)
		return
	}
	s.teamDone(w, r, c, "team-created", fmt.Sprintf(msgTeamLineCreated, c.team))
}

// handleTeamRetire retires a team, after the page has asked.
func (s *Server) handleTeamRetire(w http.ResponseWriter, r *http.Request) {
	c, ok := s.teamChangeOf(w, r)
	if !ok {
		return
	}
	sp, live, err := s.liveSpace(r.Context(), c)
	if err != nil {
		s.adminError(w, r)
		return
	}
	if !live {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamNoSuch)
		return
	}
	e := s.teamEvent(r, c, store.AdminActionTeamRetire, sp.Name)
	if err := s.store.RetireTeam(r.Context(), c.a.Name, c.team, s.now(), &e); err != nil {
		s.adminError(w, r)
		return
	}
	s.teamDone(w, r, c, "team-retired", fmt.Sprintf(msgTeamLineRetired, c.team))
}

// handleTeamMember adds a member to a team, or sets an existing
// member's end date.
func (s *Server) handleTeamMember(w http.ResponseWriter, r *http.Request) {
	c, ok := s.teamChangeOf(w, r)
	if !ok {
		return
	}
	addr := normalizeEmail(strings.TrimSpace(r.PostFormValue("email")))
	if !plainAddress(addr) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamBadAddress)
		return
	}
	m := store.TeamMember{App: c.a.Name, Team: c.team, Email: addr, CreatedBy: c.actor, CreatedAt: s.now()}
	detail, line := addr, fmt.Sprintf(msgTeamLineAdded, addr, c.team)
	if d := strings.TrimSpace(r.PostFormValue("until")); d != "" {
		t, err := time.ParseInLocation("2006-01-02", d, s.tzloc())
		if err != nil {
			s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamBadDate)
			return
		}
		m.Until = t.AddDate(0, 0, 1)
		if !m.Until.After(s.now()) {
			s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamPastDate)
			return
		}
		last := s.longDate(m.Until.Add(-time.Second))
		detail, line = addr+" until "+last, fmt.Sprintf(msgTeamLineAddedTill, addr, c.team, last)
	}
	err := s.store.PutTeamMember(r.Context(), m, s.teamEvent(r, c, store.AdminActionTeamMemberAdd, detail))
	switch {
	case err == store.ErrNoSuchTeam:
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamNoSuch)
		return
	case err != nil:
		s.adminError(w, r)
		return
	}
	s.teamDone(w, r, c, "team-added", line)
}

// handleTeamMemberRemove removes a member from one team, with
// their roles there and nowhere else.
func (s *Server) handleTeamMemberRemove(w http.ResponseWriter, r *http.Request) {
	c, ok := s.teamChangeOf(w, r)
	if !ok {
		return
	}
	addr := normalizeEmail(strings.TrimSpace(r.PostFormValue("email")))
	if !assertion.ValidTeam(c.team) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamNoSuch)
		return
	}
	if !plainAddress(addr) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamBadAddressRemove)
		return
	}
	e := s.teamEvent(r, c, store.AdminActionTeamMemberRemove, addr)
	if err := s.store.RemoveTeamMember(r.Context(), c.a.Name, c.team, addr, &e); err != nil {
		s.adminError(w, r)
		return
	}
	s.teamDone(w, r, c, "team-removed", fmt.Sprintf(msgTeamLineRemoved, addr, c.team))
}

// handleTeamRole gives a member a role in their team. The role
// must be one the app declares and not a card role.
func (s *Server) handleTeamRole(w http.ResponseWriter, r *http.Request) {
	c, ok := s.teamChangeOf(w, r)
	if !ok {
		return
	}
	addr := normalizeEmail(strings.TrimSpace(r.PostFormValue("email")))
	role := r.PostFormValue("role")
	if _, declared := c.a.Roles[role]; !declared || c.a.CardRole(role) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, fmt.Sprintf(msgTeamNoSuchRole, c.a.Label))
		return
	}
	err := s.store.GiveTeamRole(r.Context(), store.TeamRole{App: c.a.Name, Team: c.team, Email: addr, Role: role, CreatedBy: c.actor, CreatedAt: s.now()},
		s.teamEvent(r, c, store.AdminActionTeamRoleGive, role+" "+addr))
	switch {
	case err == store.ErrNotAMember:
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamNotMember)
		return
	case err != nil:
		s.adminError(w, r)
		return
	}
	s.teamDone(w, r, c, "team-given", fmt.Sprintf(msgTeamLineGiven, addr, roleLabel(c.a, role), c.team))
}

// handleTeamRoleTake takes one role from one member of one team.
func (s *Server) handleTeamRoleTake(w http.ResponseWriter, r *http.Request) {
	c, ok := s.teamChangeOf(w, r)
	if !ok {
		return
	}
	addr := normalizeEmail(strings.TrimSpace(r.PostFormValue("email")))
	role := r.PostFormValue("role")
	if !assertion.ValidTeam(c.team) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamNoSuch)
		return
	}
	if !plainAddress(addr) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgTeamBadAddressRemove)
		return
	}
	if _, declared := c.a.Roles[role]; !declared {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, fmt.Sprintf(msgTeamNoSuchRoleTake, c.a.Label))
		return
	}
	e := s.teamEvent(r, c, store.AdminActionTeamRoleTake, role+" "+addr)
	if err := s.store.TakeTeamRole(r.Context(), c.a.Name, c.team, addr, role, &e); err != nil {
		s.adminError(w, r)
		return
	}
	s.teamDone(w, r, c, "team-taken", fmt.Sprintf(msgTeamLineTaken, roleLabel(c.a, role), addr, c.team))
}

// validNoteText reports whether s is plain text with no control or format
// characters.
func validNoteText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == ' ' || r == ' ' || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}
