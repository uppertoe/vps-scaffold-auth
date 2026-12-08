// Workspaces of a @tenant app (roles.App.Tenant): the isolated accounts a
// person may hold in one app.
//
// A workspace belongs to one app, and its ID is the signed note's tenant
// claim. Only gateway administrators make workspaces and add people to them,
// on the app's admin page, behind the admin step; each change is recorded in
// the admin audit and emailed to the other administrators. Roles are given
// within one workspace, to one member, and nothing app-wide gives a role in
// a @tenant app (roles.Held, giveRefusal, inviteRole).
//
// At /verify, a person who is a current member of one workspace of the app
// is admitted within it; one who is a member of several chooses on the
// choice page (/workspace), and the choice is kept for the session, server
// side, and checked against their memberships at every request. The note
// then carries that workspace as its tenant and that workspace's roles
// alone (policy.Decide, tenantFor). Someone who is a member of none is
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

// workspacePath is the choice page.
const workspacePath = "/workspace"

// maxWorkspaceName is the longest workspace name, in characters.
const maxWorkspaceName = 80

// workspacePerson reports whether a session is a person's own sign-in, the
// only kind a workspace admits: staff, a member or a guest. A card, the
// deploy check and an unknown kind never are.
func workspacePerson(id *session.Identity) bool {
	return id != nil && (id.Kind == "" || id.Kind == session.KindMember || id.Kind == session.KindGuest)
}

// loadWorkspaces reads the workspace grants for the role data.
func (s *Server) loadWorkspaces(ctx context.Context) (roles.Workspaces, error) {
	spaces, err := s.store.ListWorkspaces(ctx)
	if err != nil {
		return roles.Workspaces{}, err
	}
	members, err := s.store.ListWorkspaceMembers(ctx)
	if err != nil {
		return roles.Workspaces{}, err
	}
	held, err := s.store.ListWorkspaceRoles(ctx)
	if err != nil {
		return roles.Workspaces{}, err
	}
	return roles.Workspaces{Spaces: spaces, Members: members, Roles: held}, nil
}

// workspaceChoice is the workspace the session has chosen in app a, for
// the decision, or "" for none. A choice of a workspace the person is not a
// current member of (removed, ended or retired) is forgotten here, however
// many memberships are left, so that a membership given back or extended
// later never takes it up again without its being made again. Only a
// person who is a current member of more than one of the app's workspaces
// has a choice to make; with one, there is nothing to choose. A failed read
// is no choice, which sends the person to choose.
func (s *Server) workspaceChoice(ctx context.Context, id *session.Identity, a *roles.App, ws roles.Workspaces, now time.Time) string {
	if !workspacePerson(id) || id.SID == 0 {
		return ""
	}
	chosen, err := s.store.WorkspaceChoice(ctx, id.SID, a.Name)
	if err != nil {
		slog.Error("workspaces: reading a session's choice", "app", logValue(a.Name), "err", logErr(err))
		return ""
	}
	mine := ws.MemberOf(a, id.Email, now)
	if chosen != "" && !slices.Contains(mine, chosen) {
		if err := s.store.ClearWorkspaceChoice(ctx, id.SID, a.Name); err != nil {
			slog.Error("workspaces: forgetting a choice", "app", logValue(a.Name), "err", logErr(err))
		}
		return ""
	}
	if len(mine) < 2 {
		return ""
	}
	return chosen
}

// redirectToChoice sends a person who must choose a workspace to the choice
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
	return s.cfg.PublicURL + workspacePath + "?" + q.Encode()
}

// workspaceUseLog records, off the database for all but one request a day,
// when each person was last admitted to each workspace, for the access
// review's clock (as roleUseLog does for each app).
type workspaceUseLog struct {
	mu   sync.Mutex
	day  int64
	seen map[store.WorkspaceUseKey]struct{}
}

func (s *Server) recordWorkspaceUse(ctx context.Context, app, ws, email string, now time.Time) {
	l := &s.wsUse
	k := store.WorkspaceUseKey{App: app, Workspace: ws, Email: strings.ToLower(email)}
	day := now.Unix() / 86400
	l.mu.Lock()
	if day != l.day || l.seen == nil {
		l.day, l.seen = day, map[store.WorkspaceUseKey]struct{}{}
	}
	if _, ok := l.seen[k]; ok {
		l.mu.Unlock()
		return
	}
	l.seen[k] = struct{}{}
	l.mu.Unlock()
	if err := s.store.RecordWorkspaceUse(ctx, app, ws, k.Email, now); err != nil {
		slog.Error("record workspace use", "app", logValue(app), "err", logErr(err))
		l.mu.Lock()
		if l.day == day {
			delete(l.seen, k)
		}
		l.mu.Unlock()
	}
}

// warnWorkspaces says at start what the operator should know: an app whose
// workspaces are kept although the manifest no longer opts it in (nothing
// is sent for it), and a @tenant app while the gateway has no signing key
// (the tenant is carried only in the notes). Only apps and counts are
// logged, never a workspace or an address.
func (s *Server) warnWorkspaces(ctx context.Context, logf func(string, ...any)) {
	spaces, err := s.store.ListWorkspaces(ctx)
	if err != nil {
		slog.Error("workspaces: reading workspaces for the start-up check", "err", logErr(err))
		return
	}
	kept := map[string]int{}
	for _, w := range spaces {
		if w.RetiredAt.IsZero() && !s.appRoles.Tenant(w.App) {
			kept[w.App]++
		}
	}
	for _, app := range sortedSetKeys(kept) {
		logf("WARNING: workspaces: %s has %d %s, but the manifest does not declare @tenant for it, so its workspaces are kept and no tenant is sent for it", app, kept[app], pluralWord(kept[app], "workspace", "workspaces"))
	}
	if s.signer == nil && s.mldsa == nil {
		for _, a := range s.appRoles.Sorted() {
			if a.Tenant {
				logf("WARNING: workspaces: %s declares @tenant, but the gateway has no signing key, so no note carries its tenant and the app cannot tell its workspaces apart", a.Name)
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

// workspaceView is the choice page.
type workspaceView struct {
	App, Lead, Redirect string
	Current             *workspaceOption
	Options             []workspaceOption
	ReturnHref          string
	Labels              map[string]string
}

type workspaceOption struct{ ID, Name string }

// workspaceApp is the @tenant app the choice page names, or nil.
func (s *Server) workspaceApp(name string) *roles.App {
	a, ok := s.appRoles.Apps[name]
	if !ok || !a.Tenant {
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

// workspaceNames maps each of app's workspaces to its name.
func workspaceNames(ws roles.Workspaces, app string) map[string]string {
	out := map[string]string{}
	for _, w := range ws.Spaces {
		if w.App == app {
			out[w.ID] = w.Name
		}
	}
	return out
}

// handleWorkspace shows the choice page: the workspaces of the app the
// person is a current member of, the one this session has chosen marked.
// A GET changes nothing.
func (s *Server) handleWorkspace(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	q := r.URL.Query()
	rd := q.Get("rd")
	id, ok := s.readSession(r, now)
	if !ok || !workspacePerson(id) {
		http.Redirect(w, r, s.loginURL(s.choiceURL(q.Get("app"), rd)), http.StatusFound)
		return
	}
	st, fresh := s.roleDataFresh(r.Context())
	if !fresh {
		s.renderUnavailable(w, s.choiceURL(q.Get("app"), rd))
		return
	}
	// An app that does not use workspaces, an unknown name and an app the
	// person is a member of no workspace of get the same answer, which
	// names no app, so the page cannot be used to learn which apps use
	// workspaces.
	a := s.workspaceApp(q.Get("app"))
	var mine []string
	if a != nil {
		mine = st.ws.MemberOf(a, id.Email, now)
	}
	if len(mine) == 0 {
		s.render(w, http.StatusForbidden, "message", pageData{Title: msgWsNoneTitle, Message: msgWsNone, LinkHref: s.cfg.PublicURL + "/welcome", LinkText: msgWsBack})
		return
	}
	csrf, err := s.sessions.EnsureCSRF(w, r, csrfTTL, now)
	if err != nil {
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
		return
	}
	back := s.choiceReturn(a, rd)
	names := workspaceNames(st.ws, a.Name)
	chosen := ""
	if len(mine) == 1 {
		chosen = mine[0]
	} else if c, err := s.store.WorkspaceChoice(r.Context(), id.SID, a.Name); err == nil && slices.Contains(mine, c) {
		chosen = c
	}
	v := &workspaceView{App: a.Name, Redirect: back, Lead: fmt.Sprintf(msgWsChooseLead, a.Label),
		Labels: map[string]string{"Current": msgWsCurrentLabel, "Open": msgWsOpenButton}}
	if len(mine) == 1 {
		v.Lead = fmt.Sprintf(msgWsOneLead, a.Label)
	}
	for _, ws := range mine {
		o := workspaceOption{ID: ws, Name: names[ws]}
		if ws == chosen {
			v.Current = &o
			continue
		}
		v.Options = append(v.Options, o)
	}
	if v.Current != nil {
		v.ReturnHref = back
		v.Labels["Return"] = fmt.Sprintf(msgWsReturn, a.Label)
	}
	s.render(w, http.StatusOK, "workspace", pageData{Title: msgWsChooseTitle, CSRF: csrf, Workspace: v})
}

// handleWorkspaceChoose records the session's choice of workspace: a
// same-origin post with the form token, of a workspace of the app that the
// person is a current member of. Anything else changes nothing.
func (s *Server) handleWorkspaceChoose(w http.ResponseWriter, r *http.Request) {
	now := s.now()
	id, ok := s.readSession(r, now)
	if !ok || !workspacePerson(id) {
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
		s.render(w, http.StatusForbidden, "message", pageData{Title: msgWsRefusedTitle, Message: msgWsExpired, LinkHref: s.choiceURL(appName, rd), LinkText: msgWsBack})
		return
	}
	st, fresh := s.roleDataFresh(r.Context())
	if !fresh {
		s.renderUnavailable(w, s.choiceURL(appName, rd))
		return
	}
	// A choice in an app that does not use workspaces gets the same answer
	// as a choice of a workspace the person is not a member of.
	a, ws := s.workspaceApp(appName), r.PostFormValue("workspace")
	if a == nil || !slices.Contains(st.ws.MemberOf(a, id.Email, now), ws) {
		s.logRefusal(refusedRole, r, "a choice of a workspace the person is not a member of", "email", id.Email, "app", appName)
		s.render(w, http.StatusForbidden, "message", pageData{Title: msgWsRefusedTitle, Message: msgWsRefused, LinkHref: s.choiceURL(appName, rd), LinkText: msgWsBack})
		return
	}
	if err := s.store.SetWorkspaceChoice(r.Context(), id.SID, a.Name, ws); err != nil {
		slog.Error("workspaces: recording a choice", "app", logValue(a.Name), "err", logErr(err))
		s.render(w, http.StatusInternalServerError, "message", pageData{Title: "Something went wrong"})
		return
	}
	http.Redirect(w, r, s.choiceReturn(a, rd), http.StatusSeeOther)
}

// --- The admin page's Workspaces section ---

// wsSectionView is the Workspaces section of a @tenant app's page.
type wsSectionView struct {
	Heading, Note, None string
	NoMembers           string
	Spaces              []wsSpaceView
	Retired             string
	Roles               []roleOption
	Left                []orphanRow
	LeftHead, LeftNote  string
	Today               string
	Labels              map[string]string
}

type wsSpaceView struct {
	ID, Name         string
	Members          []wsMemberView
	Asking           bool
	AskText          string
	RetireHref, Keep string
}

type wsMemberView struct {
	Email, Until string
	NoEnd        bool
	Held, Others []roleOption
}

// workspaceSection is the Workspaces section of app a's page, from the
// role data in w; retire is the workspace whose retirement is being
// confirmed, if any.
func (s *Server) workspaceSection(ctx context.Context, w *rolesWorld, a *roles.App, retire string) (*wsSectionView, error) {
	ws, err := s.loadWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	now := s.now()
	v := &wsSectionView{
		Heading: msgWsAdminHeading, Note: fmt.Sprintf(msgWsAdminNote, a.Label),
		None: fmt.Sprintf(msgWsAdminNone, a.Label), NoMembers: msgWsAdminNoMembers,
		LeftHead: msgWsAdminLeftHead, LeftNote: fmt.Sprintf(msgWsAdminLeftNote, a.Label),
		Today: now.In(s.tzloc()).Format("2006-01-02"),
		Labels: map[string]string{
			"ID": msgWsAdminIDLabel, "IDHint": msgWsAdminIDHint, "Name": msgWsAdminNameLabel, "Create": msgWsAdminCreate,
			"Member": msgWsAdminMember, "Roles": msgWsAdminRoles, "Until": msgWsAdminUntil, "NoRoles": msgWsAdminNoRoles,
			"AddLabel": msgWsAdminAddLabel, "AddUntil": msgWsAdminAddUntil, "Add": msgWsAdminAdd, "Remove": msgWsAdminRemove,
			"Give": msgWsAdminGive, "Take": msgWsAdminTake, "Retire": msgWsAdminRetire, "RetireYes": msgWsAdminRetireYes,
		},
	}
	for _, role := range a.RoleOrder {
		if !a.CardRole(role) {
			v.Roles = append(v.Roles, roleOption{Role: role, Label: a.Roles[role]})
		}
	}
	var retired []string
	for _, sp := range ws.Spaces {
		if sp.App != a.Name {
			continue
		}
		if !sp.RetiredAt.IsZero() {
			retired = append(retired, sp.ID)
			continue
		}
		sv := wsSpaceView{ID: sp.ID, Name: sp.Name,
			RetireHref: "/admin/apps/" + url.PathEscape(a.Name) + "?retire=" + url.QueryEscape(sp.ID) + "#ws-" + sp.ID}
		if retire == sp.ID {
			sv.Asking, sv.AskText, sv.Keep = true, fmt.Sprintf(msgWsAdminRetireAsk, sp.Name), msgWsAdminRetireKeep
		}
		for _, m := range ws.Members {
			if m.App != a.Name || m.Workspace != sp.ID {
				continue
			}
			mv := wsMemberView{Email: m.Email, Until: msgWsAdminNoEnd, NoEnd: m.Until.IsZero()}
			if !m.Until.IsZero() {
				mv.Until = s.day(m.Until.Add(-time.Second))
				if !now.Before(m.Until) {
					mv.Until = fmt.Sprintf(msgPersonEnded, mv.Until)
				}
			}
			held := map[string]bool{}
			for _, r := range ws.Roles {
				if r.App == a.Name && r.Workspace == sp.ID && r.Email == m.Email {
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
		v.Retired = msgWsAdminRetired + " " + strings.Join(retired, ", ")
	}
	// Every app-wide grant of a declared role gives nothing in a @tenant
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

// wsChange is one workspace change an administrator posts: the app, the
// workspace named in the path, and the page to return to.
type wsChange struct {
	a     *roles.App
	ws    string
	actor string
}

// wsChangeOf checks a workspace change's post: the form token from the
// gateway's own page, and an app the manifest opts into workspaces. It
// answers the refusal itself and reports false.
func (s *Server) wsChangeOf(w http.ResponseWriter, r *http.Request) (wsChange, bool) {
	if !s.checkCSRF(w, r) {
		return wsChange{}, false
	}
	a, ok := s.appFromPath(w, r)
	if !ok {
		return wsChange{}, false
	}
	if !a.Tenant || s.isRemoved(a) {
		s.renderApp(w, r, http.StatusBadRequest, a, nil, nil, fmt.Sprintf(msgWsNotTenant, a.Label))
		return wsChange{}, false
	}
	return wsChange{a: a, ws: r.PathValue("ws"), actor: s.adminActor(r)}, true
}

// wsEvent is the admin audit's record of a workspace change.
func (s *Server) wsEvent(r *http.Request, c wsChange, action, detail string) store.AdminEvent {
	return store.AdminEvent{Actor: c.actor, Action: action, Target: c.a.Name + ":" + c.ws, Detail: detail,
		ClientIP: clientIP(r), UserAgent: clampUserAgent(r.UserAgent()), CreatedAt: s.now()}
}

// wsDone drops the role cache, so the change applies at the next request,
// emails the other administrators, and returns to the app's page.
func (s *Server) wsDone(w http.ResponseWriter, r *http.Request, c wsChange, notice, line string) {
	s.forgetRoles()
	s.emailOtherAdmins(c.actor, fmt.Sprintf(msgWsChangeSubject, c.a.Label), []string{line})
	s.redirectDone(w, r, "/admin/apps/"+url.PathEscape(c.a.Name), notice, "")
}

// liveSpace returns the workspace c names when it is in use.
func (s *Server) liveSpace(ctx context.Context, c wsChange) (store.Workspace, bool, error) {
	spaces, err := s.store.ListWorkspaces(ctx)
	if err != nil {
		return store.Workspace{}, false, err
	}
	for _, sp := range spaces {
		if sp.App == c.a.Name && sp.ID == c.ws && sp.RetiredAt.IsZero() {
			return sp, true, nil
		}
	}
	return store.Workspace{}, false, nil
}

// handleWorkspaceCreate makes a workspace. Its ID must be a valid tenant
// claim (assertion.ValidTenant) that the app has never used.
func (s *Server) handleWorkspaceCreate(w http.ResponseWriter, r *http.Request) {
	c, ok := s.wsChangeOf(w, r)
	if !ok {
		return
	}
	c.ws = strings.TrimSpace(r.PostFormValue("id"))
	name := strings.TrimSpace(r.PostFormValue("name"))
	switch {
	case !assertion.ValidTenant(c.ws):
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsBadID)
		return
	case name == "" || utf8.RuneCountInString(name) > maxWorkspaceName || !validNoteText(name):
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsNoName)
		return
	}
	err := s.store.CreateWorkspace(r.Context(), store.Workspace{App: c.a.Name, ID: c.ws, Name: name, CreatedBy: c.actor, CreatedAt: s.now()},
		s.wsEvent(r, c, store.AdminActionWorkspaceCreate, name))
	switch {
	case err == store.ErrWorkspaceExists:
		s.renderApp(w, r, http.StatusConflict, c.a, nil, nil, fmt.Sprintf(msgWsIDUsed, c.a.Label, c.ws))
		return
	case err != nil:
		s.adminError(w, r)
		return
	}
	s.wsDone(w, r, c, "ws-created", fmt.Sprintf(msgWsLineCreated, c.ws))
}

// handleWorkspaceRetire retires a workspace, after the page has asked.
func (s *Server) handleWorkspaceRetire(w http.ResponseWriter, r *http.Request) {
	c, ok := s.wsChangeOf(w, r)
	if !ok {
		return
	}
	sp, live, err := s.liveSpace(r.Context(), c)
	if err != nil {
		s.adminError(w, r)
		return
	}
	if !live {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsNoSuch)
		return
	}
	e := s.wsEvent(r, c, store.AdminActionWorkspaceRetire, sp.Name)
	if err := s.store.RetireWorkspace(r.Context(), c.a.Name, c.ws, s.now(), &e); err != nil {
		s.adminError(w, r)
		return
	}
	s.wsDone(w, r, c, "ws-retired", fmt.Sprintf(msgWsLineRetired, c.ws))
}

// handleWorkspaceMember adds a member to a workspace, or sets an existing
// member's end date.
func (s *Server) handleWorkspaceMember(w http.ResponseWriter, r *http.Request) {
	c, ok := s.wsChangeOf(w, r)
	if !ok {
		return
	}
	addr := normalizeEmail(strings.TrimSpace(r.PostFormValue("email")))
	if !plainAddress(addr) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsBadAddress)
		return
	}
	m := store.WorkspaceMember{App: c.a.Name, Workspace: c.ws, Email: addr, CreatedBy: c.actor, CreatedAt: s.now()}
	detail, line := addr, fmt.Sprintf(msgWsLineAdded, addr, c.ws)
	if d := strings.TrimSpace(r.PostFormValue("until")); d != "" {
		t, err := time.ParseInLocation("2006-01-02", d, s.tzloc())
		if err != nil {
			s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsBadDate)
			return
		}
		m.Until = t.AddDate(0, 0, 1)
		if !m.Until.After(s.now()) {
			s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsPastDate)
			return
		}
		last := s.longDate(m.Until.Add(-time.Second))
		detail, line = addr+" until "+last, fmt.Sprintf(msgWsLineAddedTill, addr, c.ws, last)
	}
	err := s.store.PutWorkspaceMember(r.Context(), m, s.wsEvent(r, c, store.AdminActionWorkspaceMemberAdd, detail))
	switch {
	case err == store.ErrNoSuchWorkspace:
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsNoSuch)
		return
	case err != nil:
		s.adminError(w, r)
		return
	}
	s.wsDone(w, r, c, "ws-added", line)
}

// handleWorkspaceMemberRemove removes a member from one workspace, with
// their roles there and nowhere else.
func (s *Server) handleWorkspaceMemberRemove(w http.ResponseWriter, r *http.Request) {
	c, ok := s.wsChangeOf(w, r)
	if !ok {
		return
	}
	addr := normalizeEmail(strings.TrimSpace(r.PostFormValue("email")))
	if !assertion.ValidTenant(c.ws) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsNoSuch)
		return
	}
	if !plainAddress(addr) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsBadAddressRemove)
		return
	}
	e := s.wsEvent(r, c, store.AdminActionWorkspaceMemberRemove, addr)
	if err := s.store.RemoveWorkspaceMember(r.Context(), c.a.Name, c.ws, addr, &e); err != nil {
		s.adminError(w, r)
		return
	}
	s.wsDone(w, r, c, "ws-removed", fmt.Sprintf(msgWsLineRemoved, addr, c.ws))
}

// handleWorkspaceRole gives a member a role in their workspace. The role
// must be one the app declares and not a card role.
func (s *Server) handleWorkspaceRole(w http.ResponseWriter, r *http.Request) {
	c, ok := s.wsChangeOf(w, r)
	if !ok {
		return
	}
	addr := normalizeEmail(strings.TrimSpace(r.PostFormValue("email")))
	role := r.PostFormValue("role")
	if _, declared := c.a.Roles[role]; !declared || c.a.CardRole(role) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, fmt.Sprintf(msgWsNoSuchRole, c.a.Label))
		return
	}
	err := s.store.GiveWorkspaceRole(r.Context(), store.WorkspaceRole{App: c.a.Name, Workspace: c.ws, Email: addr, Role: role, CreatedBy: c.actor, CreatedAt: s.now()},
		s.wsEvent(r, c, store.AdminActionWorkspaceRoleGive, role+" "+addr))
	switch {
	case err == store.ErrNotAMember:
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsNotMember)
		return
	case err != nil:
		s.adminError(w, r)
		return
	}
	s.wsDone(w, r, c, "ws-given", fmt.Sprintf(msgWsLineGiven, addr, roleLabel(c.a, role), c.ws))
}

// handleWorkspaceRoleTake takes one role from one member of one workspace.
func (s *Server) handleWorkspaceRoleTake(w http.ResponseWriter, r *http.Request) {
	c, ok := s.wsChangeOf(w, r)
	if !ok {
		return
	}
	addr := normalizeEmail(strings.TrimSpace(r.PostFormValue("email")))
	role := r.PostFormValue("role")
	if !assertion.ValidTenant(c.ws) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsNoSuch)
		return
	}
	if !plainAddress(addr) {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, msgWsBadAddressRemove)
		return
	}
	if _, declared := c.a.Roles[role]; !declared {
		s.renderApp(w, r, http.StatusBadRequest, c.a, nil, nil, fmt.Sprintf(msgWsNoSuchRoleTake, c.a.Label))
		return
	}
	e := s.wsEvent(r, c, store.AdminActionWorkspaceRoleTake, role+" "+addr)
	if err := s.store.TakeWorkspaceRole(r.Context(), c.a.Name, c.ws, addr, role, &e); err != nil {
		s.adminError(w, r)
		return
	}
	s.wsDone(w, r, c, "ws-taken", fmt.Sprintf(msgWsLineTaken, roleLabel(c.a, role), addr, c.ws))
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
