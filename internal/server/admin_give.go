package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The guided Give access flow: GET /admin/give shows one step at a time, and
// POST /admin/give saves. It is another way into what the app page's picker
// and review do, for one change:
//
//  1. Who: a person by address, a list, or everyone at a domain group.
//  2. App and role: the app's tiles, then the roles that can be given to
//     that who, as large choices.
//  3. How long: for a person only, no end date or a last day.
//  4. Check: what will change, in words worked out from the gateway's
//     data, with the warnings, and Save.
//
// Each step is a GET page whose form sends what has been chosen so far in
// the query, so the flow needs no script and changes nothing until Save.
// Every step is worked out again from the whole query, and Save, a POST with
// the form token, works the change out from its own fields alone: nothing a
// step said is trusted. Save goes through saveRoleChanges, the app page's
// own save, so the store's checks, the admin log and the email to the other
// administrators are the same.

const givePath = "/admin/give"

// The steps, by number. A list or a domain group skips giveStepLong.
const (
	giveStepWho   = 1
	giveStepApp   = 2
	giveStepLong  = 3
	giveStepCheck = 4
)

// giveCountCap is the most list members whose access is worked out one by
// one for the counts; a longer list is described without them.
const giveCountCap = 500

// giveInput is what a step's query, or Save's form, says has been chosen.
// Nothing in it is trusted until evalGive has checked it.
type giveInput struct {
	Kind, Ref string // store.AssignPerson, AssignList or AssignDomainGroup
	App, Role string
	End       string // "", "none" or "date"
	Day       string // the last day, 2006-01-02, when End is "date"
	Back      string // person:<address>, app:<name> or group:<name>
	Step      int    // the step asked for, to go back to one
	// refLong and dayLong mark a who or a last day longer than any real one
	// (giveRefMax, giveDayMax). The value is dropped and the step refuses
	// it: cutting it short could name a different, valid who or day.
	refLong, dayLong bool
}

// The longest who and last day readGiveInput accepts: an email address, and
// a day written 2006-01-02.
const (
	giveRefMax = 254
	giveDayMax = 10
)

func readGiveInput(v url.Values) giveInput {
	in := giveInput{
		Kind: v.Get("kind"), Ref: strings.TrimSpace(v.Get("ref")),
		App: clampRunes(v.Get("app"), 64), Role: clampRunes(v.Get("role"), 64),
		End: v.Get("end"), Day: strings.TrimSpace(v.Get("until")),
		Back: clampRunes(v.Get("back"), 300),
	}
	// The People page names a person with ?person=.
	if p := strings.TrimSpace(v.Get("person")); p != "" && in.Kind == "" && in.Ref == "" {
		in.Kind, in.Ref = store.AssignPerson, p
	}
	if utf8.RuneCountInString(in.Ref) > giveRefMax {
		in.Ref, in.refLong = "", true
	}
	if utf8.RuneCountInString(in.Day) > giveDayMax {
		in.Day, in.dayLong = "", true
	}
	switch in.Kind {
	case store.AssignPerson:
		in.Ref = normalizeEmail(in.Ref)
	case store.AssignList, store.AssignDomainGroup:
		in.Ref = normalizeGroupName(in.Ref)
	}
	if in.End != "none" && in.End != "date" {
		in.End = ""
	}
	in.Step, _ = strconv.Atoi(v.Get("step"))
	return in
}

// giveFlow is a giveInput worked out against the gateway's data: how far it
// is valid, and the change it names once it is.
type giveFlow struct {
	in      giveInput
	who     bool       // the who names a person, list or domain group that exists
	app     *roles.App // the app, once chosen and declared
	role    bool       // the role can be given to the who
	long    bool       // the end is settled; always for a group
	change  roleChange // the give, once every step is valid
	same    bool       // the change is already in place: the role, with the same end
	reach   int        // the first step not yet done
	shown   int        // the step to show
	problem string     // why a choice cannot be used
	pStep   int        // the step problem belongs to

	aud *giveAudience // who the who is, worked out once
}

// steps are the flow's steps for its who: a group has no How long.
func (f *giveFlow) steps() []int {
	if f.in.Kind == store.AssignList || f.in.Kind == store.AssignDomainGroup {
		return []int{giveStepWho, giveStepApp, giveStepCheck}
	}
	return []int{giveStepWho, giveStepApp, giveStepLong, giveStepCheck}
}

func (f *giveFlow) complete() bool { return f.reach > giveStepCheck }

func (f *giveFlow) fail(step int, msg string) {
	if f.problem == "" {
		f.problem, f.pStep = msg, step
	}
}

// giveAudience is what the gateway knows about the who: for a person, how
// they sign in and what they hold; for a list, its members (through its
// includes) and which of them are not staff.
type giveAudience struct {
	label     string
	tier      string // a person's tier, as sign-in would give it
	sub       roles.Subject
	members   []string
	outsiders int
	subs      []roles.Subject // the members' subjects, when counted
	staff     []bool          // whether each counted member is staff
	counted   bool
	feed      bool
	staffOnly bool // the list is staff only now
}

// audience works out the who's audience.
func (s *Server) audience(ctx context.Context, w *rolesWorld, kind, ref string) (*giveAudience, error) {
	aud := &giveAudience{}
	switch kind {
	case store.AssignPerson:
		sub, tier, _, err := s.personSubject(ctx, ref)
		if err != nil {
			return nil, err
		}
		aud.label, aud.sub, aud.tier = ref, sub, tier
	case store.AssignList:
		aud.label, aud.feed = w.groupLabel(ref), w.feeds[ref]
		staffOnly, _ := s.staffOnlyLists(ctx)
		aud.staffOnly = staffOnly[ref]
		members, _, err := s.store.GroupMembersResolved(ctx, ref)
		if err != nil {
			return nil, err
		}
		aud.members = members
		aud.counted = len(members) <= giveCountCap
		for _, m := range members {
			staff := s.known(ctx, m)
			if !staff {
				aud.outsiders++
			}
			if aud.counted {
				sub, _, _, err := s.personSubject(ctx, m)
				if err != nil {
					return nil, err
				}
				aud.subs = append(aud.subs, sub)
				aud.staff = append(aud.staff, staff)
			}
		}
	case store.AssignDomainGroup:
		aud.label = w.groupLabel(ref)
	}
	return aud, nil
}

// staffAfter reports whether a list will be staff only once it holds role.
func (aud *giveAudience) staffAfter(role string) bool {
	return aud.staffOnly || role != roles.UserRole
}

// already counts the people the who names who can already reach what role
// in a opens, and how many the role would reach; ok is false when they
// cannot be counted (a domain group, or a list too long to count).
func (s *Server) already(w *rolesWorld, a *roles.App, kind, role string, aud *giveAudience) (have, of int, ok bool) {
	env := roles.Env{Networks: s.cfg.NetworkRanges, Domains: w.domains, Now: w.now}
	held := func(sub roles.Subject) bool {
		return roles.Admits(a, s.declaredOnly(a.Name, roles.Held(a, sub, w.as, env)), role)
	}
	switch kind {
	case store.AssignPerson:
		if held(aud.sub) {
			return 1, 1, true
		}
		return 0, 1, true
	case store.AssignList:
		if !aud.counted {
			return 0, 0, false
		}
		staffOnly := aud.staffAfter(role)
		for i, sub := range aud.subs {
			// A list that is staff only does not count an outsider as its
			// member, so the role reaches only its staff.
			if staffOnly && !aud.staff[i] {
				continue
			}
			of++
			if held(sub) {
				have++
			}
		}
		return have, of, true
	}
	return 0, 0, false
}

// giveFlowRefusal is why role cannot be given to the who in the guided flow,
// or "". It is giveRefusal, the app page's own test, and one more: a group
// that already holds the role is not offered it again.
func (s *Server) giveFlowRefusal(ctx context.Context, w *rolesWorld, a *roles.App, as store.RoleAssignment) string {
	if msg := s.giveRefusal(ctx, w, a, as); msg != "" {
		return msg
	}
	if as.Kind == store.AssignPerson {
		return ""
	}
	for _, x := range w.assigned(a.Name, as.Role) {
		if x.Kind == as.Kind && x.Ref == as.Ref {
			return fmt.Sprintf(msgGiveHeldAlready, w.groupLabel(as.Ref))
		}
	}
	return ""
}

// evalGive works out how far in is valid, from the gateway's data alone.
func (s *Server) evalGive(ctx context.Context, w *rolesWorld, in giveInput) (*giveFlow, error) {
	f := &giveFlow{in: in, reach: giveStepWho}
	defer func() {
		f.shown = f.reach
		if f.problem != "" {
			f.shown = f.pStep
		} else if in.Step >= giveStepWho && in.Step < f.reach {
			f.shown = in.Step
		}
		if f.shown > giveStepCheck {
			f.shown = giveStepCheck
		}
		if f.shown == giveStepLong && !contains2(f.steps(), giveStepLong) {
			f.shown = giveStepApp
		}
	}()

	// 1. Who.
	switch in.Kind {
	case store.AssignPerson:
		if !plainAddress(in.Ref) {
			if in.Ref != "" || in.refLong {
				f.fail(giveStepWho, msgGiveNotAddress)
			}
			return f, nil
		}
	case store.AssignList, store.AssignDomainGroup:
		if !s.validHolder(w, in.Kind, in.Ref) {
			if in.Ref != "" || in.refLong {
				f.fail(giveStepWho, msgGiveNoSuchHolder)
			}
			return f, nil
		}
	default:
		if in.Kind != "" {
			f.fail(giveStepWho, msgGiveNoSuchHolder)
		}
		return f, nil
	}
	f.who = true
	aud, err := s.audience(ctx, w, in.Kind, in.Ref)
	if err != nil {
		return nil, err
	}
	f.aud = aud
	f.reach = giveStepApp

	// 2. App and role.
	if in.App == "" {
		return f, nil
	}
	a, ok := s.appRoles.Apps[in.App]
	if !ok {
		f.fail(giveStepApp, msgGiveNoSuchApp)
		return f, nil
	}
	f.app = a
	if in.Role == "" {
		return f, nil
	}
	as := store.RoleAssignment{App: a.Name, Role: in.Role, Kind: in.Kind, Ref: in.Ref}
	if msg := s.giveFlowRefusal(ctx, w, a, as); msg != "" {
		f.fail(giveStepApp, msg)
		return f, nil
	}
	f.role = true
	f.reach = giveStepLong

	// 3. How long: a person's end, through the app page's own reading of
	// a day; a group has none.
	if in.Kind != store.AssignPerson {
		f.long = true
		f.change = roleChange{Give: true, A: as}
		f.reach = giveStepCheck + 1
		return f, nil
	}
	switch in.End {
	case "none":
		f.change = roleChange{Give: true, A: as}
	case "date":
		if in.dayLong {
			f.fail(giveStepLong, msgGiveBadDate)
			return f, nil
		}
		if in.Day == "" {
			f.fail(giveStepLong, msgGiveNoDate)
			return f, nil
		}
		c, msg := s.personChange(a, in.Role, in.Ref, in.Day)
		switch msg {
		case "":
			f.change = c
		case msgPersonPastDate:
			f.fail(giveStepLong, msgGivePastDate)
			return f, nil
		default:
			f.fail(giveStepLong, msgGiveBadDate)
			return f, nil
		}
	default:
		return f, nil
	}
	f.change.A.How = ""
	if msg := s.giveFlowRefusal(ctx, w, a, f.change.A); msg != "" {
		f.fail(giveStepLong, msg)
		return f, nil
	}
	f.long = true
	f.reach = giveStepCheck + 1
	// A role the access review has put on its way to removal can be given
	// again as it is: saving starts its clock again (G86).
	_, due := s.reviewDue(ctx, w, f.change.A)
	f.same = heldAsIs(w, f.change.A) && !due
	return f, nil
}

// heldAsIs reports whether a person already holds the role as is gives it,
// with the same end, so that saving would change nothing.
func heldAsIs(w *rolesWorld, as store.RoleAssignment) bool {
	for _, x := range w.assigned(as.App, as.Role) {
		if x.Kind == store.AssignPerson && x.Ref == as.Ref && w.current(x) && x.Until.Equal(as.Until) {
			return true
		}
	}
	return false
}

func contains2(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// --- Where the flow returns ---

// giveBackHref is the page the flow was opened from, from its back value:
// a person, an app or a group, each checked; "" for any other.
func (s *Server) giveBackHref(w *rolesWorld, back string) string {
	kind, ref, _ := strings.Cut(back, ":")
	switch kind {
	case "person":
		if a := normalizeEmail(ref); plainAddress(a) {
			return personHref(a)
		}
	case "app":
		if _, ok := s.appRoles.Apps[ref]; ok {
			return "/admin/apps/" + url.PathEscape(ref)
		}
	case "group":
		if _, ok := w.groups[ref]; ok && authz.ValidGroupName(ref) {
			return "/admin/groups/" + ref
		}
	}
	return ""
}

// giveEntry is the flow's address from another page: the who and the app
// it already knows, and the page to return to. A person is named by
// ?person=, as the People page has always named one.
func giveEntry(kind, ref, app, back string) string {
	if kind != store.AssignPerson {
		return giveInput{Kind: kind, Ref: ref, App: app, Back: back}.href(0)
	}
	q := url.Values{"person": {ref}}
	for k, v := range map[string]string{"app": app, "back": back} {
		if v != "" {
			q.Set(k, v)
		}
	}
	return givePath + "?" + q.Encode()
}

// whoHref is the page of the who: the person, or the group.
func whoHref(kind, ref string) string {
	if kind == store.AssignPerson {
		return personHref(ref)
	}
	if authz.ValidGroupName(ref) {
		return "/admin/groups/" + ref
	}
	return "/admin/"
}

// --- The page ---

type giveField struct{ Name, Value string }

type giveStepView struct {
	N            int
	Label, Href  string
	Done, Active bool
}

type giveChoice struct {
	Name, Label string
	Selected    bool
}

type giveTile struct {
	Name, Label, Href string
	Current           bool
}

type giveRoleView struct {
	I                  int
	Value, Label, Desc string
	Already            string
	Off                string // why it cannot be chosen
	Checked            bool
	Sum                *giveSummary
}

type giveSummary struct {
	Head     string
	Lines    []string
	Warnings []string
}

type giveFact struct{ Label, Value string }

// giveView is one step of the flow.
type giveView struct {
	Step                int // giveStepWho … giveStepCheck
	Number, Of          int
	StepOf              string
	Stepper             []giveStepView
	CloseHref           string
	Problem             string
	Who                 *giveWhoView
	PersonValue         string
	Lists, Domains      []giveChoice
	Keep                []giveField // the choices so far, for a step's form
	Apps                []giveTile
	AppLabel            string
	RolesIn             string
	Roles               []giveRoleView
	NoRoles             string
	NextLabel           string
	End, Day, Today     string
	Facts               []giveFact
	Sum                 *giveSummary
	Post                []giveField // Save's fields
	BackHref            string
	Same                bool // nothing would change, so there is no Save
	T                   giveWords
	AnyRoleSum, AnyRole bool
}

type giveWhoView struct {
	Kind, Label, Detail, ChangeHref string
	Initials                        string
}

// giveWords is the flow's fixed wording.
type giveWords struct {
	Title, Close, StepsLabel, StepDone, Change, Next, Back                   string
	WhoHead, Person, PersonDetail, PersonLabel                               string
	List, ListDetail, ListLabel, ListChoose, NoLists                         string
	Domain, DomainDetail, DomainLabel, DomainChoose, NoDomains, NewGroupHref string
	AppHead, AppsLabel, ChooseApp, PickRole                                  string
	LongHead, NoEnd, NoEndDetail, Until, UntilDetail, UntilLabel             string
	CheckHead, Save, SaveNote, WhatChanges, WarningsHead                     string
}

var giveText = giveWords{
	Title: msgGiveTitle, Close: msgGiveClose, StepsLabel: msgGiveStepsLabel, StepDone: msgGiveStepDone, Change: msgGiveChange, Next: msgGiveNext, Back: msgGiveBack,
	WhoHead: msgGiveWhoHead, Person: msgGivePerson, PersonDetail: msgGivePersonDetail, PersonLabel: msgGivePersonLabel,
	List: msgGiveList, ListDetail: msgGiveListDetail, ListLabel: msgGiveListLabel, ListChoose: msgGiveListChoose, NoLists: msgGiveNoLists,
	Domain: msgGiveDomain, DomainDetail: msgGiveDomainDetail, DomainLabel: msgGiveDomainLabel, DomainChoose: msgGiveDomainChoose, NoDomains: msgGiveNoDomains, NewGroupHref: newGroupHref,
	AppHead: msgGiveAppHead, AppsLabel: msgGiveAppsLabel, ChooseApp: msgGiveChooseApp, PickRole: msgGivePickRole,
	LongHead: msgGiveLongHead, NoEnd: msgGiveNoEnd, NoEndDetail: msgGiveNoEndDetail, Until: msgGiveUntil, UntilDetail: msgGiveUntilDetail, UntilLabel: msgGiveUntilLabel,
	CheckHead: msgGiveCheckHead, Save: msgGiveSave, SaveNote: msgGiveSaveNote, WhatChanges: msgGiveWhatChanges, WarningsHead: msgGiveWarningsHead,
}

// keep is the query for the choices in in, without the names drop lists.
func (in giveInput) keep(drop ...string) []giveField {
	all := []giveField{
		{"kind", in.Kind}, {"ref", in.Ref}, {"app", in.App}, {"role", in.Role},
		{"end", in.End}, {"until", in.Day}, {"back", in.Back},
	}
	var out []giveField
	for _, f := range all {
		if f.Value == "" || contains(drop, f.Name) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// href is the flow's address for in at step (0 for whichever step is due).
func (in giveInput) href(step int, drop ...string) string {
	q := url.Values{}
	for _, f := range in.keep(drop...) {
		q.Set(f.Name, f.Value)
	}
	if step > 0 {
		q.Set("step", strconv.Itoa(step))
	}
	if len(q) == 0 {
		return givePath
	}
	return givePath + "?" + q.Encode()
}

// handleAdminGive shows the step the query has reached.
func (s *Server) handleAdminGive(w http.ResponseWriter, r *http.Request) {
	world, err := s.loadRolesWorld(r.Context())
	if err != nil {
		s.adminError(w, r)
		return
	}
	f, err := s.evalGive(r.Context(), world, readGiveInput(r.URL.Query()))
	if err != nil {
		s.adminError(w, r)
		return
	}
	s.renderGive(w, r, http.StatusOK, world, f, "")
}

// handleAdminGiveSave saves the change Save's own fields name, worked out
// again from the start; anything that no longer holds shows the step it
// belongs to, with nothing saved.
func (s *Server) handleAdminGiveSave(w http.ResponseWriter, r *http.Request) {
	if !s.checkCSRF(w, r) {
		return
	}
	ctx := r.Context()
	world, err := s.loadRolesWorld(ctx)
	if err != nil {
		s.adminError(w, r)
		return
	}
	in := readGiveInput(r.PostForm)
	in.Step = 0
	f, err := s.evalGive(ctx, world, in)
	if err != nil {
		s.adminError(w, r)
		return
	}
	if f.who && in.Kind != store.AssignPerson && (in.End != "" || in.Day != "" || in.dayLong) {
		f.fail(giveStepApp, msgGiveGroupNoEnd)
		f.shown = giveStepApp
	}
	if f.same {
		// Saving would change nothing: the Check step says so, without
		// Save, and nothing is written or logged.
		s.renderGive(w, r, http.StatusBadRequest, world, f, msgGiveNotSaved)
		return
	}
	if f.problem != "" || !f.complete() {
		msg := msgGiveNotSaved
		if f.problem != "" {
			msg += " " + f.problem
			f.problem = ""
		}
		s.renderGive(w, r, http.StatusBadRequest, world, f, msg)
		return
	}
	n, err := s.saveRoleChanges(r, world, f.app, []roleChange{f.change})
	switch {
	case staleGroupErr(err):
		f.shown = giveStepWho
		s.renderGive(w, r, http.StatusConflict, world, f, msgGiveStale)
		return
	case err != nil:
		s.adminError(w, r)
		return
	case n == 0:
		s.renderGive(w, r, http.StatusBadRequest, world, f, msgGiveNotSaved)
		return
	}
	done := s.giveBackHref(world, in.Back)
	if done == "" {
		done = whoHref(in.Kind, in.Ref)
	}
	s.redirectDone(w, r, done, "roles-saved", "")
}

// renderGive draws the step f.shown.
func (s *Server) renderGive(w http.ResponseWriter, r *http.Request, status int, world *rolesWorld, f *giveFlow, warning string) {
	ctx := r.Context()
	in := f.in
	v := &giveView{Step: f.shown, Problem: f.problem, T: giveText, CloseHref: s.giveBackHref(world, in.Back)}
	if v.CloseHref == "" {
		v.CloseHref = "/admin/"
	}

	// The stepper.
	steps := f.steps()
	labels := map[int]string{giveStepWho: msgGiveStepWho, giveStepApp: msgGiveStepApp, giveStepLong: msgGiveStepLong, giveStepCheck: msgGiveStepCheck}
	for i, n := range steps {
		sv := giveStepView{N: i + 1, Label: labels[n], Active: n == f.shown, Done: n < f.reach && n < f.shown}
		if n < f.reach || n == giveStepWho {
			sv.Href = in.href(n)
		}
		if sv.Active {
			v.Number = i + 1
		}
		v.Stepper = append(v.Stepper, sv)
	}
	v.Of = len(steps)
	v.StepOf = fmt.Sprintf(msgGiveStepOf, v.Number, v.Of)

	// The who, chosen.
	if f.who {
		v.Who = s.giveWho(world, in, f.aud)
		v.Who.ChangeHref = in.href(giveStepWho)
	}

	switch f.shown {
	case giveStepWho:
		if in.Kind == store.AssignPerson {
			v.PersonValue = in.Ref
		}
		names := make([]string, 0, len(world.groups))
		for n := range world.groups {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool {
			return strings.ToLower(world.groupLabel(names[i])) < strings.ToLower(world.groupLabel(names[j]))
		})
		for _, n := range names {
			c := giveChoice{Name: n, Label: world.groupLabel(n), Selected: in.Ref == n}
			if world.groups[n].Kind == store.GroupKindDomain {
				c.Selected = c.Selected && in.Kind == store.AssignDomainGroup
				v.Domains = append(v.Domains, c)
			} else {
				c.Selected = c.Selected && in.Kind == store.AssignList
				v.Lists = append(v.Lists, c)
			}
		}
		v.Keep = in.keep("kind", "ref")

	case giveStepApp:
		for _, a := range world.m.Sorted() {
			v.Apps = append(v.Apps, giveTile{Name: a.Name, Label: a.Label, Current: f.app != nil && f.app.Name == a.Name,
				Href: giveInput{Kind: in.Kind, Ref: in.Ref, App: a.Name, Back: in.Back, End: in.End, Day: in.Day}.href(0)})
		}
		v.Keep = in.keep("role")
		v.NextLabel = msgGiveNextCheck
		if in.Kind == store.AssignPerson {
			v.NextLabel = msgGiveNextLong
		}
		if a := f.app; a != nil {
			v.AppLabel, v.RolesIn = a.Label, fmt.Sprintf(msgGiveRolesIn, a.Label)
			for _, role := range a.RoleOrder {
				if a.CardRole(role) {
					continue // only a card can hold a card role
				}
				as := store.RoleAssignment{App: a.Name, Role: role, Kind: in.Kind, Ref: in.Ref}
				rv := giveRoleView{I: len(v.Roles), Value: role, Label: a.Roles[role], Desc: roleDescription(a, role),
					Off: s.giveFlowRefusal(ctx, world, a, as), Checked: role == in.Role}
				if rv.Off == "" {
					rv.Already = s.alreadyLine(world, a, in.Kind, role, f.aud)
					sum := s.giveSummary(ctx, world, a, roleChange{Give: true, A: as}, f.aud, false)
					rv.Sum = &sum
					v.AnyRole = true
				} else {
					rv.Checked = false
				}
				v.Roles = append(v.Roles, rv)
			}
			if !v.AnyRole {
				v.NoRoles = fmt.Sprintf(msgGiveNoRoles, a.Label, f.aud.label)
			}
		}

	case giveStepLong:
		v.Keep = in.keep("end", "until")
		v.End, v.Day = in.End, in.Day
		v.Today = s.now().In(s.tzloc()).Format("2006-01-02")
		v.NextLabel = msgGiveNextCheck

	case giveStepCheck:
		a := f.app
		sum := s.giveSummary(ctx, world, a, f.change, f.aud, !f.same)
		v.Sum, v.Same = &sum, f.same
		v.Facts = []giveFact{{msgGiveFactWho, f.aud.label}, {msgGiveFactApp, a.Label}, {msgGiveFactRole, a.Roles[in.Role]}}
		if in.Kind == store.AssignPerson {
			last := msgGiveNoEnd
			if !f.change.A.Until.IsZero() {
				last = s.longDate(f.change.A.Until.Add(-time.Second))
			}
			v.Facts = append(v.Facts, giveFact{msgGiveFactLastDay, last})
		}
		// Save carries the change, and nothing else, for Save to check again.
		v.Post = []giveField{{"kind", in.Kind}, {"ref", in.Ref}, {"app", a.Name}, {"role", in.Role}}
		if in.Kind == store.AssignPerson {
			v.Post = append(v.Post, giveField{"end", in.End})
			if in.End == "date" {
				v.Post = append(v.Post, giveField{"until", in.Day})
			}
		}
		if in.Back != "" {
			v.Post = append(v.Post, giveField{"back", in.Back})
		}
		prev := giveStepApp
		if in.Kind == store.AssignPerson {
			prev = giveStepLong
		}
		v.BackHref = in.href(prev)
	}
	s.renderAdmin(w, r, status, "admin_give", adminData{Title: msgGiveTitle, Give: v, Warning: warning, Focus: true})
}

// giveWho is the card for the who chosen.
func (s *Server) giveWho(w *rolesWorld, in giveInput, aud *giveAudience) *giveWhoView {
	v := &giveWhoView{Kind: in.Kind, Label: aud.label}
	switch in.Kind {
	case store.AssignPerson:
		v.Initials = initials(in.Ref)
		tier := "a guest"
		switch aud.tier {
		case authz.RoleAdmin, authz.RoleUser:
			tier = "staff"
		case authz.RoleMember:
			tier = "a member"
		}
		v.Detail = fmt.Sprintf(msgGiveWhoPersonTier, tier)
	case store.AssignList:
		v.Detail = fmt.Sprintf(msgGiveWhoList, len(aud.members), pluralWord(len(aud.members), "person", "people"), w.listKept(in.Ref))
	case store.AssignDomainGroup:
		v.Detail = msgGiveWhoDomainNone
		if ds := atDomains(w.domains[in.Ref]); len(ds) > 0 {
			v.Detail = fmt.Sprintf(msgGiveWhoDomain, joinOr(ds))
		}
	}
	return v
}

func atDomains(ds []string) []string {
	out := make([]string, len(ds))
	for i, d := range ds {
		out[i] = "@" + d
	}
	return out
}

// roleDescription is a role's one line: the app's own note for it
// (@role-note) where the manifest gives one; otherwise, for the User role,
// what it opens, from the app's paths. Any other role without a note is
// shown by its label alone.
func roleDescription(a *roles.App, role string) string {
	if n := a.RoleNotes[role]; n != "" {
		return n
	}
	if role != roles.UserRole {
		return ""
	}
	var kept []string
	for _, p := range a.Paths {
		if p.Open() || p.Role == roles.UserRole || a.CardRole(p.Role) {
			continue
		}
		if l := a.Roles[p.Role]; l != "" && !contains(kept, l) {
			kept = append(kept, l)
		}
	}
	if len(kept) == 0 {
		return fmt.Sprintf(msgGiveUserAll, a.Label)
	}
	return fmt.Sprintf(msgGiveUserExcept, a.Label, joinOr(kept))
}

// alreadyLine says how many of the people the who names already reach what
// the role opens; "" when none do, or when they cannot be counted.
func (s *Server) alreadyLine(w *rolesWorld, a *roles.App, kind, role string, aud *giveAudience) string {
	have, of, ok := s.already(w, a, kind, role, aud)
	if !ok || have == 0 {
		return ""
	}
	switch {
	case kind == store.AssignPerson:
		return fmt.Sprintf(msgGiveAlreadyPerson, aud.label)
	case of == 1:
		return msgGiveAlreadyOne
	case have == of && of == 2:
		return msgGiveAlreadyBoth
	case have == of:
		return fmt.Sprintf(msgGiveAlreadyAll, of)
	case have == 1:
		return fmt.Sprintf(msgGiveAlreadySome1, of)
	}
	return fmt.Sprintf(msgGiveAlreadySome, have, of)
}

// giveSummary is "What will change" for one give: a headline, the facts
// under it, and, with warnings, what the Check step warns of.
func (s *Server) giveSummary(ctx context.Context, w *rolesWorld, a *roles.App, c roleChange, aud *giveAudience, warnings bool) giveSummary {
	var sum giveSummary
	as := c.A
	role := roleLabel(a, as.Role)
	switch as.Kind {
	case store.AssignPerson:
		var current *store.RoleAssignment
		for _, x := range w.assigned(a.Name, as.Role) {
			if x.Kind == store.AssignPerson && x.Ref == as.Ref && w.current(x) {
				x := x
				current = &x
			}
		}
		last := ""
		if !as.Until.IsZero() {
			last = s.longDate(as.Until.Add(-time.Second))
		}
		removeOn, due := s.reviewDue(ctx, w, as)
		switch {
		case current != nil && current.Until.Equal(as.Until) && due:
			sum.Head = fmt.Sprintf(msgSumPersonDue, as.Ref, role, a.Label, s.longDate(removeOn), as.Ref, a.Label, as.Ref)
		case current != nil && current.Until.Equal(as.Until) && last == "":
			sum.Head = fmt.Sprintf(msgSumPersonSameAny, as.Ref, role, a.Label)
		case current != nil && current.Until.Equal(as.Until):
			sum.Head = fmt.Sprintf(msgSumPersonSame, as.Ref, role, a.Label, last)
		case current != nil && as.Until.IsZero():
			sum.Head = fmt.Sprintf(msgSumPersonDropEnd, as.Ref, role, a.Label)
		case current != nil:
			sum.Head = fmt.Sprintf(msgSumPersonNewEnd, as.Ref, role, a.Label, last)
		case last != "":
			sum.Head = fmt.Sprintf(msgSumPersonUntil, as.Ref, role, a.Label, last)
		default:
			sum.Head = fmt.Sprintf(msgSumPerson, as.Ref, role, a.Label)
		}
		if current == nil {
			if l := s.alreadyLine(w, a, as.Kind, as.Role, aud); l != "" {
				sum.Lines = append(sum.Lines, l)
			}
		}
	case store.AssignList:
		label := w.groupLabel(as.Ref)
		n := len(aud.members)
		_, of, counted := s.already(w, a, as.Kind, as.Role, aud)
		switch {
		case n == 0:
			sum.Head = fmt.Sprintf(msgSumListEmpty, label, role, a.Label)
		case counted && of < n:
			sum.Head = fmt.Sprintf(msgSumListSome, of, n, label, role, a.Label)
		case n == 1:
			sum.Head = fmt.Sprintf(msgSumListOne, label, role, a.Label)
		default:
			sum.Head = fmt.Sprintf(msgSumList, n, label, role, a.Label)
		}
		if aud.staffOnly && aud.outsiders > 0 {
			sum.Lines = append(sum.Lines, fmt.Sprintf(msgSumListStaffOnly, label))
		}
		if l := s.alreadyLine(w, a, as.Kind, as.Role, aud); l != "" {
			sum.Lines = append(sum.Lines, l)
		}
		if aud.feed {
			sum.Lines = append(sum.Lines, fmt.Sprintf(msgSumLaterFeed, label))
		} else {
			sum.Lines = append(sum.Lines, fmt.Sprintf(msgSumLaterList, label))
		}
	case store.AssignDomainGroup:
		ds := atDomains(w.domains[as.Ref])
		if len(ds) == 0 {
			sum.Head = fmt.Sprintf(msgSumDomainNone, w.groupLabel(as.Ref), role, a.Label)
		} else {
			sum.Head = fmt.Sprintf(msgSumDomain, joinOr(ds), role, a.Label)
			sum.Lines = append(sum.Lines, fmt.Sprintf(msgSumDomainAll, joinOr(ds)))
		}
	}
	if warnings {
		sum.Warnings = s.giveWarnings(ctx, w, a, c, aud)
	}
	return sum
}

// giveWarnings are the consequences the Check step warns of: those the app
// page's review shows (reviewWarnings), and those of the who.
func (s *Server) giveWarnings(ctx context.Context, w *rolesWorld, a *roles.App, c roleChange, aud *giveAudience) []string {
	out := s.reviewWarnings(ctx, w, a, []roleChange{c})
	as := c.A
	// The other apps the group already gives access to.
	var others []string
	if as.Kind == store.AssignList || as.Kind == store.AssignDomainGroup {
		seen := map[string]bool{}
		for _, x := range w.as {
			if x.App != a.Name && x.Kind == as.Kind && x.Ref == as.Ref && w.m.Ordinary(x.App, x.Role) && !seen[x.App] {
				seen[x.App] = true
				others = append(others, w.m.Apps[x.App].Label)
			}
		}
		sort.Strings(others)
	}
	switch as.Kind {
	case store.AssignPerson:
		if aud.tier != authz.RoleAdmin && aud.tier != authz.RoleUser {
			out = append(out, fmt.Sprintf(msgWarnPersonOutsider, as.Ref))
		}
	case store.AssignList:
		label := w.groupLabel(as.Ref)
		if len(others) > 0 {
			out = append(out, fmt.Sprintf(msgWarnListOtherApps, label, joinAnd(others)))
		}
		// A list a feed fills with people who are not staff is warned of by
		// reviewWarnings; a list kept by hand with them is refused.
		if as.Role != roles.UserRole && !aud.staffOnly && aud.outsiders == 0 {
			out = append(out, fmt.Sprintf(msgWarnStaffOnlyNew, label))
		}
	case store.AssignDomainGroup:
		label := w.groupLabel(as.Ref)
		if len(others) > 0 {
			out = append(out, fmt.Sprintf(msgWarnDomainOtherApps, label, joinAnd(others)))
		}
		st, _ := s.roleDataLoaded(ctx)
		var fresh []string
		for _, d := range w.domains[as.Ref] {
			if !st.staff[d] {
				fresh = append(fresh, "@"+d)
			}
		}
		if len(fresh) > 0 {
			out = append(out, fmt.Sprintf(msgWarnDomainStaff, joinOr(fresh)))
		}
	}
	return out
}
