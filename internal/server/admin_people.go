package server

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The People page (GET /admin/people): a search for an address and the
// people seen lately, and, with ?email=, one person: what they can reach and
// why, the lists they are on, where they are signed in, what has happened
// lately, and their invitations. The page reads what the other admin pages
// read and changes nothing; each action on it posts to the handler the other
// pages use.
//
// What a person can reach is worked out as /verify would for a session
// started now at that address, away from any network: the tier sign-in
// would give it (staff, member or guest), its lists without the staff-only
// ones for an outsider, and roles.Held over the same assignments.

const peoplePath = "/admin/people"

// personBack is the person view to return to after an action taken on it:
// the form says back=person, and addr is a whole address. Anything else
// returns where the action's own page would.
func personBack(r *http.Request, addr string) (string, bool) {
	if r.PostFormValue("back") != "person" {
		return "", false
	}
	if e := normalizeEmail(addr); plainAddress(e) {
		return personHref(e), true
	}
	return "", false
}

// personHref is the person view of an address.
func personHref(email string) string {
	return peoplePath + "?email=" + url.QueryEscape(email)
}

// The People page's strings. DRAFTS awaiting the owner's approval.
const (
	msgPeopleTitle        = "People"
	msgPeopleSearchLabel  = "Email address"
	msgPeopleSearchButton = "Find"
	msgPeopleRecentHead   = "Seen lately"
	msgPeopleRecentNone   = "Nobody has used an app in the last seven days."
	msgPeopleBack         = "People"
	// msgPersonHolds heads the grid of roles: the part of the address before
	// the "@", the apps in which the person holds a role and the apps declared.
	msgPersonHolds   = "%s holds roles in %d of %d apps"
	msgPersonListsHd = "Groups"
	msgPersonTeamsHd = "Teams"
	msgPersonSessHd  = "Signed in on"
	msgPersonLately  = "Lately"
	msgPersonInvites = "Invitations"
	// The facts under the address.
	msgPersonSignsInAs   = "Credentialed as"
	msgPersonLastSignIn  = "Last sign-in"
	msgPersonDevice      = "Device"
	msgPersonPasskeys    = "Passkeys"
	msgPersonAuth        = "Authenticator"
	msgPersonAdmin       = "Administrator"
	msgPersonNoSignIn    = "None recorded"
	msgPersonNoPasskey   = "None"
	msgPersonNoDevice    = "Not known"
	msgPersonGiveAccess  = "Grant a role"
	msgPersonSignOutAll  = "Sign out everywhere"
	msgPersonAddToList   = "Add to a list"
	msgPersonNoLists     = "This person is not on any list."
	msgPersonNotSignedIn = "This person is not signed in anywhere."
	msgPersonNothingLate = "Nothing has been recorded in the last 30 days."
	msgPersonAccessLog   = "Open the access log"
	msgPersonAuditLog    = "Open the admin audit"
	msgPersonEnd         = "End"
	msgPersonStaffOnly   = "Staff only"
	// msgPersonStaffOnlyT is the pill's title.
	msgPersonStaffOnlyT = "Only the staff on this list count as its members."
	msgPersonSeeInvites = "Open in Invitations"
	// The grid of roles: its columns, the missing facts and the phrase for
	// each source a role is held through. The owner approved these on 8
	// December 2026, except the guests' source, which is today's wording.
	msgGridApp        = "App"
	msgGridRole       = "Role"
	msgGridHeld       = "Held through"
	msgGridUntil      = "Until"
	msgGridLastUsed   = "Last used"
	msgGridNoEnd      = "No end date"
	msgGridNotUsed    = "Not used"
	msgSrcPerson      = "A grant to %s"
	msgSrcDomain      = "Everyone at %s"
	msgSrcGroup       = "The %s group"
	msgSrcTeam        = "The %s team"
	msgSrcNetwork     = "The %s"
	msgWhyGuests      = "because anyone may sign up"
	msgWhyNetwork     = "on the %s, only while they are on it"
	msgPersonNotOpen  = "%s are not open to %s."
	msgPersonNotOpen1 = "%s is not open to %s."
	// The panels under the grid: how a group is filled, and the team.
	msgGroupRoster    = ", filled from the roster"
	msgGroupByHand    = ", kept by hand" // DRAFT, not yet approved
	msgTeamMember     = ", as a member"
	msgNoTeams        = "This person is not in any team." // DRAFT, not yet approved
	msgThrough        = "through"
	msgCredStaff      = "Staff, through the trusted organisation %s"
	msgLatelyOpened   = "Opened %s"
	msgLatelyBy       = "by %s"
	msgPersonPasskeyN = "%d passkeys"
	msgPersonPasskey1 = "One passkey"
	// The admin audit, filtered to one person from the People page.
	msgAuditFor = "Only the actions about %s, or taken by them, are listed."
	msgAuditAll = "List every action"
	// msgAuditScope follows msgAuditFor: the audit, and Lately, read only
	// the latest adminEventScan actions.
	msgAuditScope = "Only the latest %d admin actions are searched."
	// msgLatelyScope is under Lately: the days, sign-in records and admin
	// actions it reads.
	msgLatelyScope = "Only the last %d days, the latest %d sign-in records and the latest %d admin actions are searched."
)

// What the admin audit's ?email= filter and the person view's Lately read:
// the latest adminEventScan admin actions, and for Lately, the latest
// latelyAuthScan sign-in records of the last latelyDays days.
const (
	adminEventScan = 250
	latelyAuthScan = 200
	latelyDays     = 30
)

// peopleView is the People page: the search and the people seen lately,
// or one person.
type peopleView struct {
	Query, Problem         string
	SearchLabel, SearchBtn string
	RecentHead, RecentNone string
	Recent                 []recentPerson
	Person                 *personView
	BackText, BackHref     string
	T                      peopleText
}

// peopleText is the person view's wording.
type peopleText struct {
	GiveAccess, SignOutAll, SignOut, ThisBrowser  string
	SignsInAs, LastSignIn, Device, Passkeys, Auth string
	End, NoEnd, NotUsed                           string
	App, Role, Held, Until, LastUsed              string
	Lists, Teams, NoTeams, StaffOnly, NoLists     string
	AddToList, Roster, ByHand, AsMember, Through  string
	StaffOnlyTitle                                string
	SignedInOn, NotSignedIn                       string
	Lately, NothingLately, AccessLog, AuditLog    string
	Invitations, SeeInvites                       string
}

var peopleWords = peopleText{
	GiveAccess: msgPersonGiveAccess, SignOutAll: msgPersonSignOutAll, SignOut: msgSessSignOut, ThisBrowser: msgSessThisBrowser,
	SignsInAs: msgPersonSignsInAs, LastSignIn: msgPersonLastSignIn, Device: msgPersonDevice, Passkeys: msgPersonPasskeys, Auth: msgPersonAuth,
	End: msgPersonEnd, NoEnd: msgGridNoEnd, NotUsed: msgGridNotUsed,
	App: msgGridApp, Role: msgGridRole, Held: msgGridHeld, Until: msgGridUntil, LastUsed: msgGridLastUsed,
	Lists: msgPersonListsHd, Roster: msgGroupRoster, ByHand: msgGroupByHand, AsMember: msgTeamMember, Through: msgThrough, Teams: msgPersonTeamsHd, NoTeams: msgNoTeams, StaffOnly: msgPersonStaffOnly, StaffOnlyTitle: msgPersonStaffOnlyT, NoLists: msgPersonNoLists, AddToList: msgPersonAddToList,
	SignedInOn: msgPersonSessHd, NotSignedIn: msgPersonNotSignedIn,
	Lately: msgPersonLately, NothingLately: msgPersonNothingLate, AccessLog: msgPersonAccessLog, AuditLog: msgPersonAuditLog,
	Invitations: msgPersonInvites, SeeInvites: msgPersonSeeInvites,
}

type recentPerson struct {
	Email, Href, Sites string
	Last               template.HTML
}

// personView is one person.
type personView struct {
	Email, Initials string
	// Kind is Staff, Member or Guest, as the Sessions page names them;
	// Reason says why staff (a domain group, linked, or Administrator).
	Kind, KindTone     string
	Reason, ReasonHref string
	// Credential is the "Credentialed as" fact; Through is the domain the
	// header names, linked to ReasonHref, for staff who are such through a
	// domain group.
	Credential, Through string
	LastSignIn          template.HTML
	Device              string
	NoSignIn, NoDevice  bool
	PasskeysOn          bool
	Passkeys            string
	NoPasskey           bool
	AuthOn              bool
	Auth                string
	NoAuth              bool
	ReachHead           string
	Apps                []personApp
	Roles               []personRole
	NotOpen             string
	Lists               []personList
	Teams               []personTeam
	AddLists            []groupRef
	Sessions            []personSessionRow
	Lately              []latelyItem
	LatelyScope         string
	AccessHref          string
	AuditHref           string
	Invites             []personInvite
	SignedIn            bool
	SessionsAsk         string
	FirstPart, GiveHref string
}

// personApp is one declared app: the lines that open it.
type personApp struct {
	Name, Label string
	Open        bool
	Lines       []reachLine
}

// reachLine is one way a person holds a role: the role, the icon and phrase
// for the source it is held through, and its end date. Take is set only for
// a direct grant, which the page can end.
type reachLine struct {
	Role, Icon, Source, Title string
	Until                     string
	Network                   bool
	Take                      string
}

// personRole is one row of the grid: a role in an app, held through one
// source. LastUsed is the app's last use by the person, the same on every
// row of the app.
type personRole struct {
	App, Label string
	reachLine
	LastUsed template.HTML
}

type personList struct {
	Name, Label, Href string
	Feed, StaffOnly   bool
}

// personTeam is a team the person is a member of.
type personTeam struct {
	Name, Href, App string
}

type personSessionRow struct {
	ID                               int64
	Device, Method                   string
	SignedIn, Seen                   template.HTML
	DeviceMissing, Mine, Card, Guest bool
	Ask                              string
}

type latelyItem struct {
	at      time.Time
	What    string
	When    template.HTML
	Detail  string
	Refused bool
}

type personInvite struct {
	ID                  int64
	App, AppLabel, Role string
	State, Tone, Href   string
}

// handleAdminPeople is the People page.
func (s *Server) handleAdminPeople(w http.ResponseWriter, r *http.Request) {
	v := &peopleView{
		SearchLabel: msgPeopleSearchLabel, SearchBtn: msgPeopleSearchButton,
		RecentHead: msgPeopleRecentHead, RecentNone: msgPeopleRecentNone,
		BackText: msgPeopleBack, BackHref: peoplePath, T: peopleWords,
	}
	raw := strings.TrimSpace(r.URL.Query().Get("email"))
	addr := normalizeEmail(raw)
	title := msgPeopleTitle
	switch {
	case raw == "":
	case plainAddress(addr):
		p, err := s.personPage(r, addr)
		if err != nil {
			s.adminError(w, r)
			return
		}
		v.Person, v.Query, title = p, addr, addr
	default:
		if rs := []rune(raw); len(rs) > 254 {
			raw = string(rs[:254])
		}
		v.Query, v.Problem = raw, fmt.Sprintf(msgCheckNotAddress, raw)
	}
	if v.Person == nil {
		recent, err := s.recentPeople(r.Context())
		if err != nil {
			s.adminError(w, r)
			return
		}
		v.Recent = recent
	}
	s.renderAdmin(w, r, http.StatusOK, "admin_people", adminData{Title: title, People: v})
}

// recentPeople are the people who used an app in the last seven days, most
// recent first, from the access log.
func (s *Server) recentPeople(ctx context.Context) ([]recentPerson, error) {
	const shown = 12
	now := s.now()
	_, offset := now.In(s.tzloc()).Zone()
	people, err := s.store.SummarisePeople(ctx, store.AccessFilter{Since: now.Add(-7 * 24 * time.Hour)}, offset)
	if err != nil {
		return nil, err
	}
	var out []recentPerson
	for _, p := range people {
		if !plainAddress(p.Email) {
			continue // a card's session is named by its label
		}
		out = append(out, recentPerson{Email: p.Email, Href: personHref(p.Email), Last: s.stamp(p.Last), Sites: strings.Join(p.Sites, ", ")})
		if len(out) == shown {
			break
		}
	}
	return out, nil
}

// personSubject is a session started now at addr, as sign-in would make it:
// its tier, and its lists without the staff-only ones for an outsider. raw
// are every list the address is on.
func (s *Server) personSubject(ctx context.Context, addr string) (sub roles.Subject, tier string, raw []string, err error) {
	tier = s.knownRole(ctx, addr)
	if tier == authz.RoleDeny {
		tier = authz.RoleGuest
		if s.mayHoldRoleNow(ctx, addr, false) {
			tier = authz.RoleMember
		}
	}
	raw, err = s.store.GroupsForEmail(ctx, addr)
	if err != nil {
		return sub, tier, nil, err
	}
	lists := map[string]bool{}
	for _, g := range s.withoutStaffOnlyListsForOutsider(ctx, addr, tier, raw) {
		if g = strings.TrimSpace(g); g != "" && !authz.IsReservedGroup(g) {
			lists[g] = true
		}
	}
	return roles.Subject{Session: true, Email: addr, Guest: tier == authz.RoleGuest, Lists: lists}, tier, raw, nil
}

// personReach is what the subject can reach in each declared app, and why.
// held is exactly what /verify gives a session away from any network; the
// network lines are added after, marked as holding only on the network.
func (s *Server) personReach(w *rolesWorld, sub roles.Subject) []personApp {
	env := roles.Env{Networks: s.cfg.NetworkRanges, Domains: w.domains, Now: w.now}
	domain := sub.Email[strings.LastIndexByte(sub.Email, '@')+1:]
	name, _, _ := strings.Cut(sub.Email, "@")
	var out []personApp
	for _, a := range w.m.Sorted() {
		pa := personApp{Name: a.Name, Label: a.Label}
		held := s.declaredOnly(a.Name, roles.Held(a, sub, w.as, env))
		var mine []store.RoleAssignment
		for _, as := range w.as {
			if as.App == a.Name && w.m.Has(a.Name, as.Role) && !a.CardRole(as.Role) && roles.Honoured(as) {
				mine = append(mine, as)
			}
		}
		sort.SliceStable(mine, func(i, j int) bool {
			ri, rj := roleIndex(a, mine[i].Role), roleIndex(a, mine[j].Role)
			if ri != rj {
				return ri < rj
			}
			return holderOrder[mine[i].Kind] < holderOrder[mine[j].Kind]
		})
		for _, as := range mine {
			line := reachLine{Role: roleLabel(a, as.Role)}
			switch {
			case as.Kind == store.AssignNetwork:
				line.Icon, line.Network = iconNetwork, true
				line.Source = fmt.Sprintf(msgSrcNetwork, s.networkLabel(as.Ref))
				line.Title = fmt.Sprintf(msgWhyNetwork, s.networkLabel(as.Ref))
			case len(roles.Held(a, sub, []store.RoleAssignment{as}, env)) == 0:
				continue
			case as.Kind == store.AssignDomainGroup:
				line.Icon, line.Source = iconDomain, fmt.Sprintf(msgSrcDomain, domain)
			case as.Kind == store.AssignList:
				line.Icon, line.Source = iconList, fmt.Sprintf(msgSrcGroup, w.groupLabel(as.Ref))
			case as.Kind == store.AssignPerson:
				line.Icon, line.Source = iconPerson, fmt.Sprintf(msgSrcPerson, name)
				if !as.Until.IsZero() {
					line.Until = s.day(as.Until.Add(-time.Second))
				}
				line.Take = as.Role + "|" + store.AssignPerson + "|" + as.Ref
			case as.Kind == store.AssignGuests:
				line.Icon, line.Source = iconGuests, msgWhyGuests
			}
			pa.Lines = append(pa.Lines, line)
		}
		// held is the answer; the lines are why. A network line alone opens
		// the app only on the network.
		pa.Open = len(held) > 0 || len(pa.Lines) > 0
		out = append(out, pa)
	}
	return out
}

// roleIndex is a role's place in its app's order.
func roleIndex(a *roles.App, role string) int {
	for i, r := range a.RoleOrder {
		if r == role {
			return i
		}
	}
	return len(a.RoleOrder)
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// personPage builds one person's view.
func (s *Server) personPage(r *http.Request, addr string) (*personView, error) {
	ctx := r.Context()
	now := s.now()
	world, err := s.loadRolesWorld(ctx)
	if err != nil {
		return nil, err
	}
	sub, tier, raw, err := s.personSubject(ctx, addr)
	if err != nil {
		return nil, err
	}
	first, _, _ := strings.Cut(addr, "@")
	p := &personView{Email: addr, Initials: initials(addr), FirstPart: first,
		AccessHref: "/admin/access?email=" + url.QueryEscape(addr), AuditHref: "/admin/audit?email=" + url.QueryEscape(addr),
		GiveHref: giveEntry(store.AssignPerson, addr, "", "person:"+addr), SessionsAsk: fmt.Sprintf(msgSessAskPerson, addr)}

	// How they are credentialed, and why staff.
	domain := addr[strings.LastIndexByte(addr, '@')+1:]
	switch tier {
	case authz.RoleAdmin, authz.RoleUser:
		p.Kind, p.KindTone = msgSessKindStaff, "ok"
		p.Credential = p.Kind
		if tier == authz.RoleAdmin && s.isAdminEmail(addr) {
			p.Reason = msgPersonAdmin
			p.Credential += ", " + p.Reason
		} else if g := staffGroupOf(world, addr); g != "" {
			p.Through, p.ReasonHref = domain, "/admin/groups/"+g
			p.Credential = fmt.Sprintf(msgCredStaff, domain)
		}
	case authz.RoleMember:
		p.Kind, p.KindTone = msgSessKindMember, "tag"
		p.Credential = p.Kind
	default:
		p.Kind, p.KindTone = msgSessKindGuest, "tag"
		p.Credential = p.Kind
	}

	// The roles they hold, one row for each source, and the apps with none.
	p.Apps = s.personReach(world, sub)
	teams, err := s.loadTeams(ctx)
	if err != nil {
		return nil, err
	}
	lastUsed, err := s.lastUsedByApp(ctx, world, addr)
	if err != nil {
		return nil, err
	}
	p.Roles, p.Teams, p.NotOpen, p.ReachHead = s.personRoles(world, teams, p.Apps, addr, lastUsed)

	// Groups: every list they are on, through an include too.
	staffOnly, _ := s.staffOnlyLists(ctx)
	onList := map[string]bool{}
	for _, g := range raw {
		if authz.IsReservedGroup(g) {
			continue
		}
		onList[g] = true
		p.Lists = append(p.Lists, personList{Name: g, Label: world.groupLabel(g), Href: "/admin/groups/" + g,
			Feed: world.feeds[g], StaffOnly: !sub.Lists[g] && staffOnly[normalizeGroupName(g)]})
	}
	sort.Slice(p.Lists, func(i, j int) bool { return strings.ToLower(p.Lists[i].Label) < strings.ToLower(p.Lists[j].Label) })
	for name, g := range world.groups {
		if g.Kind == store.GroupKindList && !onList[name] && !world.feeds[name] {
			p.AddLists = append(p.AddLists, groupRef{Name: name, Label: world.groupLabel(name)})
		}
	}
	sort.Slice(p.AddLists, func(i, j int) bool {
		return strings.ToLower(p.AddLists[i].Label) < strings.ToLower(p.AddLists[j].Label)
	})

	// Where they are signed in.
	mine := int64(0)
	if id, ok := s.readSession(r, now); ok {
		mine = id.SID
	}
	for _, x := range s.liveSessionsNow(addr, now) {
		row := personSessionRow{ID: x.ID, Device: x.Device, SignedIn: s.stamp(x.SignedIn), Seen: s.stamp(x.LastSeen),
			Mine: x.ID == mine, Guest: x.Kind == session.KindGuest, Method: "Email code"}
		if x.Passkey != 0 {
			row.Method = "Passkey"
		}
		if row.Device == "" {
			row.Device, row.DeviceMissing = msgSessDeviceUnknown, true
		}
		where := x.Device
		if where == "" {
			where = msgSessThatBrowser
		}
		row.Ask = fmt.Sprintf(msgSessAskOne, addr, where)
		p.Sessions = append(p.Sessions, row)
	}
	p.SignedIn = len(p.Sessions) > 0

	// The last sign-in and what has happened lately.
	f := store.AccessFilter{Email: addr, EmailExact: true, Since: now.Add(-latelyDays * 24 * time.Hour)}
	events, err := s.store.ListAuthEventsFiltered(ctx, f, latelyAuthScan)
	if err != nil {
		return nil, err
	}
	signIns := s.foldSignIns(events)
	p.LastSignIn, p.NoSignIn = msgPersonNoSignIn, true
	p.Device, p.NoDevice = msgPersonNoDevice, true
	for _, e := range signIns {
		if e.OK && e.Result == msgSignedIn {
			p.LastSignIn, p.NoSignIn = s.stamp(e.At), false
			if e.Device != "" {
				p.Device, p.NoDevice = e.Device, false
			}
			break
		}
	}
	var lately []latelyItem
	for i, e := range signIns {
		if i >= 8 {
			break
		}
		what := e.Result
		if e.OK && e.How != "" && e.How != "Unknown" {
			what += ", " + strings.ToLower(e.How[:1]) + e.How[1:]
		}
		lately = append(lately, latelyItem{What: what, When: e.Time, Refused: !e.OK, Detail: e.Device, at: e.At})
	}
	_, offset := now.In(s.tzloc()).Zone()
	uses, err := s.store.SummariseAppAccess(ctx, f, offset)
	if err != nil {
		return nil, err
	}
	for i, u := range uses {
		if i >= 8 {
			break
		}
		lately = append(lately, latelyItem{What: fmt.Sprintf(msgLatelyOpened, u.Host), When: s.stamp(u.Last), at: u.Last})
	}
	adminEvents, err := s.store.ListAdminEvents(ctx, adminEventScan, 0)
	if err != nil {
		return nil, err
	}
	for _, e := range adminEvents {
		if !aboutPerson(e, addr) || e.CreatedAt.Before(f.Since) {
			continue
		}
		by, _, _ := strings.Cut(e.Actor, "@")
		detail := fmt.Sprintf(msgLatelyBy, by)
		if e.Target != addr {
			detail = s.auditText(world, e).Target + ", " + detail
		}
		lately = append(lately, latelyItem{What: adminActionLabel(e.Action), Detail: detail, When: s.stamp(e.CreatedAt), at: e.CreatedAt})
	}
	sort.SliceStable(lately, func(i, j int) bool { return lately[i].at.After(lately[j].at) })
	if len(lately) > 8 {
		lately = lately[:8]
	}
	p.Lately = lately
	p.LatelyScope = fmt.Sprintf(msgLatelyScope, latelyDays, latelyAuthScan, adminEventScan)

	// Passkeys, and an administrator's authenticator.
	if s.cfg.PasskeysEnabled {
		keys, err := s.store.ListPasskeys(ctx, addr)
		if err != nil {
			return nil, err
		}
		p.PasskeysOn = true
		switch len(keys) {
		case 0:
			p.Passkeys, p.NoPasskey = msgPersonNoPasskey, true
		case 1:
			p.Passkeys = msgPersonPasskey1
		default:
			p.Passkeys = fmt.Sprintf(msgPersonPasskeyN, len(keys))
		}
	}
	if s.cfg.TOTPEnabled && s.isAdminEmail(addr) {
		_, ok, err := s.store.GetTOTPSecret(ctx, addr)
		if err != nil {
			return nil, err
		}
		p.AuthOn, p.Auth, p.NoAuth = true, msgTOTPStatusSet, !ok
		if !ok {
			p.Auth = msgTOTPStatusNone
		}
	}

	// Invitations to this address.
	for _, v := range world.invites {
		if v.Email != addr {
			continue
		}
		state, tone := s.inviteState(world, v)
		label, role := v.App, v.Role
		if a, ok := world.m.Apps[v.App]; ok {
			label, role = a.Label, roleLabel(a, v.Role)
		}
		p.Invites = append(p.Invites, personInvite{ID: v.ID, App: v.App, AppLabel: label, Role: role, State: state, Tone: tone,
			Href: fmt.Sprintf("/admin/invitations#inv-%d", v.ID)})
	}
	return p, nil
}

// staffGroupOf is the domain group that makes addr staff: one at its domain
// that holds an app role the manifest declares, by name.
func staffGroupOf(w *rolesWorld, addr string) string {
	domain := addr[strings.LastIndexByte(addr, '@')+1:]
	var out []string
	for name, ds := range w.domains {
		if !contains(ds, domain) {
			continue
		}
		for _, as := range w.as {
			if as.Kind == store.AssignDomainGroup && as.Ref == name && w.m.Ordinary(as.App, as.Role) {
				out = append(out, name)
				break
			}
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return ""
	}
	return out[0]
}

// aboutPerson reports whether an admin audit event is about addr: an action
// on the address itself, a member added or removed, or a role given to or
// taken from them directly.
func aboutPerson(e store.AdminEvent, addr string) bool {
	return e.Target == addr || e.Detail == addr || e.Detail == "person "+addr || strings.HasPrefix(e.Detail, "person "+addr+" ")
}

// lastUsedByApp is the last time addr used each declared app, from the
// access records over every host the app serves. An app never used is absent.
func (s *Server) lastUsedByApp(ctx context.Context, w *rolesWorld, addr string) (map[string]time.Time, error) {
	_, offset := s.now().In(s.tzloc()).Zone()
	uses, err := s.store.SummariseAppAccess(ctx, store.AccessFilter{Email: addr, EmailExact: true, Since: time.Unix(0, 0)}, offset)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for _, a := range w.m.Apps {
		for _, u := range uses {
			if a.ServesHost(strings.ToLower(u.Host)) && u.Last.After(out[a.Name]) {
				out[a.Name] = u.Last
			}
		}
	}
	return out, nil
}

// personRoles turns the lines of every app, and the roles the person holds
// in their teams, into the grid's rows, in the order of the apps. It also
// returns the teams they are in, the line naming the apps that hold no role
// for them, and the heading. A team's roles come from the same reading of
// the teams that /verify uses (roles.Teams).
func (s *Server) personRoles(w *rolesWorld, teams roles.Teams, apps []personApp, addr string, lastUsed map[string]time.Time) (rows []personRole, in []personTeam, notOpen, head string) {
	name, _, _ := strings.Cut(addr, "@")
	teamName := map[string]string{}
	for _, t := range teams.Spaces {
		teamName[t.App+"/"+t.ID] = t.Name
	}
	var closed []string
	held := 0
	for _, pa := range apps {
		a := w.m.Apps[pa.Name]
		var last template.HTML
		if t, ok := lastUsed[pa.Name]; ok {
			last = template.HTML(template.HTMLEscapeString(s.day(t)))
		}
		n := len(rows)
		for _, l := range pa.Lines {
			rows = append(rows, personRole{App: pa.Name, Label: pa.Label, reachLine: l, LastUsed: last})
		}
		for _, team := range teams.MemberOf(a, addr, w.now) {
			tn := teamName[pa.Name+"/"+team]
			in = append(in, personTeam{Name: tn, App: pa.Label, Href: "/admin/apps/" + pa.Name + "#team-" + team})
			until := ""
			for _, m := range teams.Members {
				if m.App == pa.Name && m.Team == team && m.Email == addr && !m.Until.IsZero() {
					until = s.day(m.Until.Add(-time.Second))
				}
			}
			for _, role := range teams.TeamHeld(a, addr, team, w.now) {
				rows = append(rows, personRole{App: pa.Name, Label: pa.Label, LastUsed: last, reachLine: reachLine{
					Role: roleLabel(a, role), Icon: iconTeam, Source: fmt.Sprintf(msgSrcTeam, tn), Until: until}})
			}
		}
		if len(rows) > n {
			held++
		} else {
			closed = append(closed, pa.Label)
		}
	}
	head = fmt.Sprintf(msgPersonHolds, name, held, len(apps))
	switch len(closed) {
	case 0:
	case 1:
		notOpen = fmt.Sprintf(msgPersonNotOpen1, closed[0], name)
	default:
		notOpen = fmt.Sprintf(msgPersonNotOpen, joinAnd(closed), name)
	}
	return rows, in, notOpen, head
}
