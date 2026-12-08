package server

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The Apps pages: every app role and who holds it (GET /admin/apps), and one
// app's page, where its roles are given and taken away
// (GET /admin/apps/{app}). A change on an app's page is first shown for
// review ("Review the changes"), with the warnings the server finds, and is
// then saved in one transaction with a record of each change, after which the
// other administrators are emailed once.

// The strings the review and the email use. Each is kept here, once.
const (
	msgLastHolder   = "Nobody will hold %s once this is saved, so %s will be closed to everyone."
	msgNetworkOpens = "Anyone on the %s will reach %s without signing in."
	msgGuestsOpen   = "Anyone who confirms an email address will reach %s."
	// msgGuestsSignIn follows msgGuestsOpen: giving guests a role opens guest
	// sign-in on the app's hosts (openToGuests). %s is the hosts.
	msgGuestsSignIn  = "Once this is saved, anyone who confirms an email address at %s will be signed in as a guest."
	msgSaveNote      = "Saving these changes emails the other administrators, and each change is recorded in the admin log."
	msgChangeSubject = "Access to %s has changed"
	msgChangeBody    = "%s made these changes on %s:\n\n%s\nEach change is recorded in the admin log.\n"
	// msgAppsFindPerson links the Apps page to the People page. DRAFT
	// awaiting the owner's approval.
	msgAppsFindPerson = "Check what one person can open"
)

// The strings about assignments left behind for a role, or an app, the
// manifest no longer declares. DRAFTS awaiting the owner's approval.
const (
	// msgLeftoverHeading heads the table of leftovers on an app's page.
	msgLeftoverHeading = "Roles this app no longer declares"
	msgLeftoverNote    = "The app no longer declares the roles listed here, so the gateway neither admits anyone by them nor passes them to the app. Remove each assignment that is no longer needed."
	// msgLeftoverStaffOnly follows msgLeftoverNote when a leftover gives a
	// list a role other than User, which keeps the list staff only.
	msgLeftoverStaffOnly = "A list given one of the roles listed here remains staff only until you remove its assignment."
	// msgRemovedAppNote is the note on the page of an app that no Caddy
	// snippet declares any longer.
	msgRemovedAppNote = "This app is no longer set up on the gateway, so the gateway admits nobody to it. If the app was removed by mistake, set it up again instead of removing the assignments."
	// msgLeftoverLine is the attention line for a declared app with
	// leftovers, after a link to the app's page (its label).
	msgLeftoverLine = " has role assignments for roles the app no longer declares."
	// msgRemovedAppBefore and msgRemovedAppAfter surround a link to a
	// removed app's page (its name) in the attention line.
	msgRemovedAppBefore = "The app "
	msgRemovedAppAfter  = " is no longer set up on the gateway. The gateway keeps the app's role assignments until you remove them."
)

// appsView is the Apps page.
type appsView struct {
	Attention []attentionLine
	Filter    string
	Holder    string
	// PeopleHref and PeopleText link to the People page, which shows what
	// one address can reach.
	PeopleHref, PeopleText string
	Focus                  string // the sentence about the checked address or token
	Apps                   []appBlockView
	Key                    keyView
	// Sites is "Who can reach what", from ROUTE_ACCESS_FILE; nil when the
	// file is not set.
	Sites      []siteAccessView
	ReachIntro string
}

type attentionLine struct {
	Bad        bool
	Before     string
	Link, Name string
	After      string
	// Item is the line as Home's "Waiting on you" shows it.
	Item waitItem
}

// keyView is the key under the Apps page's list.
type keyView struct {
	Amber, Grey []tokenView
	Card        tokenView
	Steps       []keyStep
	// ShowAmber and ShowCard hide the key's amber and red rows until the
	// feature they explain is in use: guests or a network holding a role,
	// and a card made or a card role declared.
	ShowAmber, ShowCard bool
}

type keyStep struct {
	Step accessStep
	Bars []bool
}

func (s *Server) handleAdminApps(w http.ResponseWriter, r *http.Request) {
	world, err := s.loadRolesWorld(r.Context())
	if err != nil {
		s.adminError(w, r)
		return
	}
	q := r.URL.Query()
	// The Apps page checked an address once; the People page answers that
	// now, so an old link to the check opens the person.
	for _, k := range []string{"check", "address"} {
		if raw := strings.TrimSpace(q.Get(k)); raw != "" {
			http.Redirect(w, r, peoplePath+"?email="+url.QueryEscape(raw), http.StatusFound)
			return
		}
	}
	v := &appsView{Filter: strings.TrimSpace(q.Get("q")), Holder: q.Get("holder"), PeopleHref: peoplePath, PeopleText: msgAppsFindPerson}
	focus := &rowFocus{}
	if kind, ref, ok := parseHolderID(v.Holder); ok && kind != store.AssignPerson {
		focus.holderKind, focus.holderRef = kind, ref
		v.Focus = s.holderFocus(world, kind, ref)
	}
	filter := strings.ToLower(v.Filter)
	v.Attention = closedAppLines(world)
	for _, a := range world.m.Sorted() {
		block := s.appBlock(world, a, false, focus, nil)
		if filter != "" && !appMatches(world, a, block, filter) {
			continue
		}
		v.Apps = append(v.Apps, block)
	}
	v.Attention = append(v.Attention, leftoverLines(world)...)
	v.Attention = append(v.Attention, s.invitationLines(world)...)
	v.Key = s.key(world)
	v.Sites, v.ReachIntro = s.routeAccess(), msgReachIntro
	s.renderAdmin(w, r, http.StatusOK, "admin_apps", adminData{Title: "Apps", Apps: v, Script: rolesScript})
}

// closedAppLines are the attention lines about apps that nothing holds a
// role in, which the Apps page and Home both show.
func closedAppLines(w *rolesWorld) []attentionLine {
	var out []attentionLine
	for _, a := range w.m.Sorted() {
		// A @tenant app's roles are held within its workspaces, which its
		// own page lists; its app-wide grants are leftovers (leftoverLines).
		if a.Tenant || anyHolder(w, a) {
			continue
		}
		link := "/admin/apps/" + a.Name
		out = append(out, attentionLine{Bad: true, Before: "Nobody holds the User role in ", Link: link, Name: a.Label, After: ", so nobody can reach it.",
			Item: waitItem{Bad: true, App: a.Name, AppLabel: a.Label, Title: fmt.Sprintf(msgWaitClosedTitle, a.Label), Detail: msgWaitClosedDetail, Button: msgWaitOpenApp, Href: link}})
	}
	return out
}

// leftoverLines are the attention lines about assignments the manifest no
// longer declares: one for each declared app with a leftover role, then one
// for each app no snippet declares any longer, by name. The Apps page and
// Home both show them.
func leftoverLines(w *rolesWorld) []attentionLine {
	var out []attentionLine
	for _, a := range w.m.Sorted() {
		if a.Tenant && len(w.assigned2(a.Name)) > 0 {
			out = append(out, attentionLine{Link: "/admin/apps/" + a.Name, Name: a.Label, After: msgWsLeftLine,
				Item: waitItem{App: a.Name, AppLabel: a.Label, Title: fmt.Sprintf(msgWsWaitLeftTitle, a.Label), Detail: msgWsWaitLeftDetail, Button: msgWaitOpenApp, Href: "/admin/apps/" + a.Name}})
			continue
		}
		for _, as := range w.assigned2(a.Name) {
			if _, ok := a.Roles[as.Role]; !ok {
				out = append(out, attentionLine{Link: "/admin/apps/" + a.Name, Name: a.Label, After: msgLeftoverLine,
					Item: waitItem{App: a.Name, AppLabel: a.Label, Title: fmt.Sprintf(msgWaitLeftoverTitle, a.Label), Detail: msgWaitLeftoverDetail, Button: msgWaitOpenApp, Href: "/admin/apps/" + a.Name}})
				break
			}
		}
		for _, as := range w.assigned2(a.Name) {
			if a.CardRole(as.Role) {
				out = append(out, attentionLine{Link: "/admin/apps/" + a.Name, Name: a.Label, After: msgCardRoleLeftLine,
					Item: waitItem{App: a.Name, AppLabel: a.Label, Title: fmt.Sprintf(msgWaitCardRoleTitle, a.Label), Detail: msgWaitCardRoleDetail, Button: msgWaitOpenApp, Href: "/admin/apps/" + a.Name}})
				break
			}
		}
	}
	for _, name := range w.removedApps() {
		out = append(out, attentionLine{Before: msgRemovedAppBefore, Link: "/admin/apps/" + name, Name: name, After: msgRemovedAppAfter,
			Item: waitItem{App: name, AppLabel: name, Title: fmt.Sprintf(msgWaitRemovedTitle, name), Detail: msgWaitRemovedDetail, Button: msgWaitOpenApp, Href: "/admin/apps/" + name}})
	}
	return out
}

// removedApps are the apps, by name and sorted, that some role assignment
// names and the manifest does not declare.
func (w *rolesWorld) removedApps() []string {
	seen := map[string]bool{}
	var out []string
	for _, as := range w.as {
		if _, ok := w.m.Apps[as.App]; !ok && !seen[as.App] {
			seen[as.App] = true
			out = append(out, as.App)
		}
	}
	sort.Strings(out)
	return out
}

// anyHolder reports whether anything holds a role in the app.
func anyHolder(w *rolesWorld, a *roles.App) bool {
	for _, role := range a.RoleOrder {
		if len(w.live(a.Name, role)) > 0 || len(w.cardsFor(a.Name, role)) > 0 {
			return true
		}
	}
	return false
}

// appMatches is the filter: the app's name or host, a role's label, or the
// label of a token in one of its rows.
func appMatches(w *rolesWorld, a *roles.App, b appBlockView, f string) bool {
	if strings.Contains(strings.ToLower(a.Label), f) || strings.Contains(a.Name, f) {
		return true
	}
	for _, h := range a.Hosts {
		if strings.Contains(h, f) {
			return true
		}
	}
	for _, row := range b.Rows {
		if strings.Contains(strings.ToLower(row.Label), f) {
			return true
		}
		for _, t := range row.Tokens {
			if strings.Contains(strings.ToLower(t.Label), f) {
				return true
			}
		}
	}
	return false
}

// holderFocus is the sentence about a token clicked on the Apps page.
func (s *Server) holderFocus(w *rolesWorld, kind, ref string) string {
	n, apps := 0, map[string]bool{}
	for _, a := range w.as {
		if a.Kind == kind && a.Ref == ref && w.m.Has(a.App, a.Role) && w.m.Grants(a) {
			n++
			apps[a.App] = true
		}
	}
	t := s.holderToken(w, kind, ref)
	who := s.holderWho(w, kind, ref)
	if who != "" {
		who = strings.ToLower(who[:1]) + who[1:]
	}
	return fmt.Sprintf("%s (%s) holds %s in %s.", t.Label, who, countWords(n, "role", "roles"), countWords(len(apps), "app", "apps"))
}

// key draws the key's example tokens from the gateway's own holders where it
// has them.
func (s *Server) key(w *rolesWorld) keyView {
	k := keyView{}
	if names := s.networkNames(); len(names) > 0 {
		k.Amber = append(k.Amber, s.holderToken(w, store.AssignNetwork, names[0]))
	}
	k.Amber = append(k.Amber, s.holderToken(w, store.AssignGuests, ""))
	var dom, list string
	names := make([]string, 0, len(w.groups))
	for n := range w.groups {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if w.groups[n].Kind == store.GroupKindDomain && dom == "" {
			dom = n
		}
		if w.groups[n].Kind == store.GroupKindList && list == "" {
			list = n
		}
	}
	if dom != "" {
		k.Grey = append(k.Grey, s.holderToken(w, store.AssignDomainGroup, dom))
	}
	if list != "" {
		k.Grey = append(k.Grey, s.holderToken(w, store.AssignList, list))
	}
	if len(k.Grey) < 2 {
		k.Grey = append(k.Grey, tokenView{Icon: iconPerson, Label: "One person"})
	}
	k.Card = tokenView{Icon: iconCard, Tone: "card", Label: "One card"}
	for _, a := range w.as {
		if a.Kind == store.AssignGuests || a.Kind == store.AssignNetwork {
			k.ShowAmber = true
		}
	}
	k.ShowCard = w.anyCard || cardsDeclared(w.m)
	for _, st := range s.accessSteps() {
		r := s.reach(st.Level)
		k.Steps = append(k.Steps, keyStep{Step: st, Bars: r.Bars})
	}
	return k
}

// cardsDeclared reports whether any app in the manifest names a card role or
// a page a card opens.
func cardsDeclared(m roles.Manifest) bool {
	for _, a := range m.Sorted() {
		if len(a.CardRoles) > 0 || len(a.CardPages) > 0 {
			return true
		}
	}
	return false
}

// --- One app ---

// appView is one app's page.
type appView struct {
	Name, Label, Host string
	// GiveHref opens the guided Give access flow for this app, and Give is
	// its button's label.
	GiveHref, Give string
	RolesText      string
	Source         string
	OpenText       string
	Block          appBlockView
	Blocks         []appBlockView // Block alone, for the shared role list
	Roles          []roleOption
	People         []personRow
	Groups         []groupHereRow
	Paths          []pathRow
	// Orphans are the assignments for roles the manifest no longer
	// declares, headed by OrphanHead and OrphanNote; OrphanStaffOnly is set
	// when one of them keeps a list staff only.
	Orphans                []orphanRow
	OrphanHead, OrphanNote string
	OrphanStaffOnly        string
	// CardLeft are the assignments of a role the app now keeps for cards,
	// which give nothing, headed by CardLeftHead and CardLeftNote;
	// CardLeftStaffOnly is set when one of them keeps a list staff only.
	CardLeft                   []orphanRow
	CardLeftHead, CardLeftNote string
	CardLeftStaffOnly          string
	// Removed marks the page of an app no snippet declares any longer,
	// which shows only its leftovers, under RemovedNote.
	Removed     bool
	RemovedNote string
	// Ignored are assignments of a network or guests to a role other than
	// User, which the gateway does not honour; IgnoredHead and IgnoredNote
	// head their table.
	Ignored                  []orphanRow
	IgnoredHead, IgnoredNote string
	// Reaches are the widest-access cell for each step, 0 to 6, which the
	// page's script copies into a row as its changes are made.
	Reaches []levelReach
	// Pending is set while the page shows unsaved changes.
	Pending bool
	// PendingText counts the unsaved changes in the changes bar, as the
	// page's script does, so the page says it without the script too.
	PendingText string
	Review      *reviewView
	// Confirm is the invitation whose withdrawal is being confirmed
	// (?withdraw=id), with the confirmation's wording.
	Confirm                                 int64
	ConfirmText, ConfirmButton, ConfirmKeep string
	// PickerDone closes a picker. ChangesNone is the changes bar while
	// nothing is unsaved.
	PickerDone, ChangesNone string
	// Workspaces is the Workspaces section of a @tenant app, which takes
	// the place of the app-wide role holders (workspaces.go).
	Workspaces *wsSectionView
}

type roleOption struct{ Role, Label string }

type levelReach struct {
	Level int
	Reach reachView
}

type personRow struct {
	Email, Role, RoleLabel, How, HowTitle, Until string
	Ended                                        bool
	// NoEnd marks a role held with no end date, which the Until cell shows
	// in muted text.
	NoEnd bool
	// InviteID is set on the row of an invitation not yet accepted, which
	// gives nobody the role.
	InviteID int64
}

type groupHereRow struct {
	Token tokenView
	Who   string
	Here  string
	Other string
}

type pathRow struct {
	Patterns string
	Mono     bool
	Open     bool
	Needs    string
	Reason   string
}

type orphanRow struct {
	Role   string
	Token  tokenView
	Person string
	Value  string // the take value
}

func (s *Server) handleAdminApp(w http.ResponseWriter, r *http.Request) {
	a, ok := s.appFromPath(w, r)
	if !ok {
		return
	}
	s.renderApp(w, r, http.StatusOK, a, nil, nil, "")
}

// appFromPath returns the manifest app the path names. For an app the
// manifest does not declare but a role assignment still names, it returns a
// stand-in that declares no role, so the app's page lists every assignment
// as a leftover that can be removed and gives nothing. Any other name
// redirects to the Apps page.
func (s *Server) appFromPath(w http.ResponseWriter, r *http.Request) (*roles.App, bool) {
	name := r.PathValue("app")
	if a, ok := s.appRoles.Apps[name]; ok {
		return a, true
	}
	if name != "" {
		as, err := s.store.ListRoleAssignments(r.Context(), name)
		if err != nil {
			s.adminError(w, r)
			return nil, false
		}
		if len(as) > 0 {
			return removedApp(name), true
		}
	}
	http.Redirect(w, r, "/admin/apps", http.StatusFound)
	return nil, false
}

// removedApp is the stand-in for an app the manifest no longer declares.
func removedApp(name string) *roles.App {
	return &roles.App{Name: name, Label: name, Roles: map[string]string{}}
}

// isRemoved reports whether a is the stand-in for an app the manifest no
// longer declares.
func (s *Server) isRemoved(a *roles.App) bool {
	_, ok := s.appRoles.Apps[a.Name]
	return !ok
}

func (s *Server) renderApp(w http.ResponseWriter, r *http.Request, status int, a *roles.App, p *pending, review *reviewView, warning string) {
	world, err := s.loadRolesWorld(r.Context())
	if err != nil {
		s.adminError(w, r)
		return
	}
	v := s.appPage(world, a, p)
	v.Review = review
	v.PickerDone = msgPickerDone
	v.ChangesNone = msgChangesNone
	if a.Tenant && !s.isRemoved(a) {
		retire := ""
		if r.Method == http.MethodGet {
			retire = r.URL.Query().Get("retire")
		}
		if v.Workspaces, err = s.workspaceSection(r.Context(), world, a, retire); err != nil {
			s.adminError(w, r)
			return
		}
		// Every app-wide grant is listed once, under the Workspaces
		// section's leftovers.
		v.GiveHref, v.Ignored, v.CardLeft = "", nil, nil

	}

	if r.Method == http.MethodGet {
		// "Give access" on the People page opens a picker with the
		// person's address in it.
		if addr := normalizeEmail(r.URL.Query().Get("person")); plainAddress(addr) {
			for _, row := range v.Block.Rows {
				if row.Picker != nil {
					row.Picker.Prefill = addr
				}
			}
		}
		if id, err := strconv.ParseInt(r.URL.Query().Get("withdraw"), 10, 64); err == nil {
			for _, p := range v.People {
				if p.InviteID == id {
					v.Confirm = id
					v.ConfirmText, v.ConfirmButton, v.ConfirmKeep = fmt.Sprintf(msgWithdrawConfirm, p.Email), msgWithdrawButton, msgWithdrawKeep
				}
			}
		}
	}
	s.renderAdmin(w, r, status, "admin_app", adminData{Title: a.Label, App: v, Warning: warning, Script: rolesScript})
}

func (s *Server) appPage(w *rolesWorld, a *roles.App, p *pending) *appView {
	v := &appView{Name: a.Name, Label: a.Label, Source: a.Source, Pending: p.any(),
		OrphanHead: msgLeftoverHeading, OrphanNote: msgLeftoverNote,
		CardLeftHead: msgCardRoleLeftHeading, CardLeftNote: msgCardRoleLeftNote,
		IgnoredHead: msgIgnoredHeading, IgnoredNote: msgIgnoredNote}
	if s.isRemoved(a) {
		v.Removed, v.RemovedNote = true, msgRemovedAppNote
	} else {
		v.GiveHref, v.Give = giveEntry("", "", a.Name, "app:"+a.Name), msgTaskGive
	}
	if len(a.Hosts) > 0 {
		v.Host = a.Hosts[0]
	}
	var labels []string
	for _, role := range a.RoleOrder {
		labels = append(labels, a.Roles[role])
		v.Roles = append(v.Roles, roleOption{Role: role, Label: a.Roles[role]})
	}
	v.RolesText = joinAnd(labels)
	v.OpenText = "None"
	if n := len(a.OpenPaths()); n > 0 {
		v.OpenText = capFirst(countWords(n, "path", "paths")) + ", listed below"
	}
	if n := p.count(); n > 0 {
		v.PendingText = capFirst(numberWord(n)) + pluralWord(n, " change has", " changes have") + " not been saved."
	}
	v.Block = s.appBlock(w, a, true, nil, p)
	v.Blocks = []appBlockView{v.Block}

	used := map[string]map[string]bool{} // holder id -> roles here
	var order []string
	for _, as := range w.as {
		if as.App != a.Name {
			continue
		}
		if _, declared := a.Roles[as.Role]; !declared {
			o := orphanRow{Role: as.Role, Value: as.Role + "|" + as.Kind + "|" + as.Ref}
			if as.Kind == store.AssignPerson {
				o.Person = as.Ref
			} else {
				o.Token = s.holderToken(w, as.Kind, as.Ref)
			}
			v.Orphans = append(v.Orphans, o)
			if as.Kind == store.AssignList && as.Role != roles.UserRole {
				v.OrphanStaffOnly = msgLeftoverStaffOnly
			}
			continue
		}
		// An assignment of a role the app now keeps for cards gives
		// nothing; it is listed apart, with its Remove.
		if a.CardRole(as.Role) {
			o := orphanRow{Role: roleLabel(a, as.Role), Value: as.Role + "|" + as.Kind + "|" + as.Ref}
			if as.Kind == store.AssignPerson {
				o.Person = as.Ref
			} else {
				o.Token = s.holderToken(w, as.Kind, as.Ref)
			}
			v.CardLeft = append(v.CardLeft, o)
			if as.Kind == store.AssignList {
				v.CardLeftStaffOnly = msgLeftoverStaffOnly
			}
			continue
		}
		if as.Kind == store.AssignPerson {
			v.People = append(v.People, s.personRow(a, as))
			continue
		}
		if !roles.Honoured(as) {
			v.Ignored = append(v.Ignored, orphanRow{Role: roleLabel(a, as.Role), Token: s.holderToken(w, as.Kind, as.Ref), Value: as.Role + "|" + as.Kind + "|" + as.Ref})
			continue
		}
		id := holderID(as.Kind, as.Ref)
		if used[id] == nil {
			used[id] = map[string]bool{}
			order = append(order, id)
		}
		used[id][as.Role] = true
	}
	sort.SliceStable(v.People, func(i, j int) bool { return v.People[i].Email < v.People[j].Email })
	v.People = append(v.People, s.invitedRows(w, a)...)
	for l := 0; l <= 6; l++ {
		v.Reaches = append(v.Reaches, levelReach{Level: l, Reach: s.reach(l)})
	}
	sort.Slice(order, func(i, j int) bool {
		ki, _, _ := parseHolderID(order[i])
		kj, _, _ := parseHolderID(order[j])
		if holderOrder[ki] != holderOrder[kj] {
			return holderOrder[ki] < holderOrder[kj]
		}
		return order[i] < order[j]
	})
	for _, id := range order {
		kind, ref, _ := parseHolderID(id)
		var here []string
		for _, role := range a.RoleOrder {
			if used[id][role] {
				here = append(here, a.Roles[role])
			}
		}
		others := map[string]bool{}
		for _, as := range w.as {
			if as.App != a.Name && as.Kind == kind && as.Ref == ref && w.m.Ordinary(as.App, as.Role) {
				others[as.App] = true
			}
		}
		other := "None"
		if len(others) > 0 {
			other = strconv.Itoa(len(others))
		}
		v.Groups = append(v.Groups, groupHereRow{Token: s.holderToken(w, kind, ref), Who: s.holderWho(w, kind, ref), Here: strings.Join(here, ", "), Other: other})
	}
	for _, pth := range a.Paths {
		row := pathRow{Open: pth.Open()}
		switch {
		case pth.Rest() && len(a.Paths) == 1:
			row.Patterns = "All paths"
		case pth.Rest():
			row.Patterns = "Everything else"
		default:
			row.Patterns, row.Mono = strings.Join(pth.Patterns, " "), true
		}
		if row.Open {
			row.Needs, row.Reason = "Nothing: open to everyone", pth.Reason
		} else {
			row.Needs = "The " + a.Roles[pth.Role] + " role"
			switch {
			case (pth.Role == roles.UserRole || a.CardRole(pth.Role)) && len(a.CardRoles) > 0:
				row.Needs = fmt.Sprintf(msgNeedsWithCardRoles, a.Roles[pth.Role])
			case pth.Role == roles.UserRole && len(a.Roles) > 1:
				row.Needs += ", or any other"
			}
			row.Reason = "Not applicable"
		}
		v.Paths = append(v.Paths, row)
	}
	return v
}

// personRow is one person given a role directly. How names the
// administrator by the part of their address before the "@"; the whole
// address is in its title. An invitation (another part of the gateway) sets
// How to AssignedByInvite.
func (s *Server) personRow(a *roles.App, as store.RoleAssignment) personRow {
	p := personRow{Email: as.Ref, Role: as.Role, RoleLabel: a.Roles[as.Role], Until: "No end date", NoEnd: as.Until.IsZero()}
	by, _, _ := strings.Cut(as.CreatedBy, "@")
	switch as.How {
	case store.AssignedByInvite:
		p.How = "Accepted an invitation, " + s.day(as.CreatedAt)
	default:
		p.How = "By " + by + ", " + s.day(as.CreatedAt)
		p.HowTitle = "By " + as.CreatedBy + ", " + s.day(as.CreatedAt)
	}
	if !as.Until.IsZero() {
		// Until is the moment the role ends: the start of the day after the
		// last day it is held.
		p.Until = s.day(as.Until.Add(-time.Second))
		p.Ended = !s.now().Before(as.Until)
		if p.Ended {
			p.Until = fmt.Sprintf(msgPersonEnded, p.Until)
		}
	}
	return p
}
