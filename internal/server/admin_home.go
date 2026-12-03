package server

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Home (GET /admin/): the date and a greeting, a search for a person, four
// tasks, what is waiting on the administrator with one action each, and the
// apps. Every attention line the Overview listed is a row of "Waiting on
// you"; the conditions are the Apps, Invitations and Cards pages' own.

// homeApps is how many apps "Your apps" lists before "All n apps".
const homeApps = 6

// The icons of a "Waiting on you" row that does not concern one app.
const (
	waitIconCard   = "card"
	waitIconInvite = "invite"
	waitIconFeed   = "feed"
	waitIconGroup  = "group"
	waitIconAdmin  = "admin"
)

// waitItem is one row of "Waiting on you": an icon (the app's tile, when
// App is set), a title, a detail and one button. The button links to Href,
// or posts to Post with the CSRF token and back=home; with Confirm, it opens
// a confirmation whose ConfirmButton posts.
type waitItem struct {
	Bad                    bool
	Icon                   string
	App, AppLabel          string
	Title, Detail          string
	Button                 string
	Href, Post             string
	Confirm, ConfirmButton string
	// waitingInvite is the address of an invitation that has waited a
	// week; Home gathers several into one row.
	waitingInvite string
}

// homeTask is one of the four task tiles.
type homeTask struct {
	Key, Title, Detail, Href string
}

// homeApp is one row of "Your apps".
type homeApp struct {
	Name, Label string
	Reach       reachView
}

// homeView is the Home page.
type homeView struct {
	Date, Greeting    string
	Search, SearchBtn string
	Tasks             []homeTask
	WaitingHead       string
	Waiting           []waitItem
	Nothing           string
	AppsHead, AllApps string
	Apps              []homeApp
	Sites             []siteAccessView
	ReachIntro        string
}

// greetingName is the name Home greets an administrator by: the part of the
// address's local part before the first dot, capitalised, or the whole
// local part where nothing comes before a dot. A part with fewer than two
// letters, an initial ("j.chen") or none at all, is no name, and the
// greeting is the word alone.
func greetingName(email string) string {
	local, _, _ := strings.Cut(email, "@")
	name, _, _ := strings.Cut(local, ".")
	if name == "" {
		name = local
	}
	letters := 0
	for _, r := range name {
		if unicode.IsLetter(r) {
			letters++
		}
	}
	if letters < 2 {
		return ""
	}
	r, n := utf8.DecodeRuneInString(name)
	if n == 0 {
		return ""
	}
	return string(unicode.ToUpper(r)) + name[n:]
}

// greeting is "Morning, Eamonn.", "Afternoon, …" or "Evening, …" by the
// hour at t: morning from 5 am to noon, afternoon to 6 pm, evening after.
func greeting(t time.Time, name string) string {
	format := msgHomeEvening
	switch h := t.Hour(); {
	case h >= 5 && h < 12:
		format = msgHomeMorning
	case h >= 12 && h < 18:
		format = msgHomeAfternoon
	}
	if name == "" {
		// Without a name the greeting is the word alone: "Morning."
		return strings.TrimSuffix(strings.TrimSuffix(format, " %s."), ",") + "."
	}
	return fmt.Sprintf(format, name)
}

func (s *Server) handleAdminHome(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	codes, err := s.store.ListBreakGlassCodes(ctx)
	if err != nil {
		s.adminError(w, r)
		return
	}
	// The groups as the Groups pages see them, so that a group Home calls
	// unused is one the Groups pages mark "Not used by any app".
	view, err := s.groupViews(r)
	if err == nil {
		err = s.fillGroupRoles(r, view)
	}
	if err != nil {
		s.adminError(w, r)
		return
	}
	includes, err := s.store.ListGroupIncludes(ctx)
	if err != nil {
		s.adminError(w, r)
		return
	}
	world, err := s.loadRolesWorld(ctx)
	if err != nil {
		s.adminError(w, r)
		return
	}
	stats, err := s.cardStats(ctx)
	if err != nil {
		s.adminError(w, r)
		return
	}

	// The Apps, Invitations and Cards pages' attention lines, then the
	// feeds waiting, then the groups and administrators.
	lines := append(closedAppLines(world), leftoverLines(world)...)
	lines = append(lines, s.invitationLines(world)...)
	sortCards(codes)
	lines = append(lines, cardLines(codes, stats, s.opensNothing)...)
	if apps := s.waitingReaders(ctx); len(apps) > 0 {
		l := feedsWaitingLine(apps)
		if a, ok := s.appRoles.Apps[l.Item.App]; ok {
			l.Item.AppLabel = a.Label
		}
		lines = append(lines, l)
	}
	var items []waitItem
	for _, l := range lines {
		items = append(items, l.Item)
	}
	items = gatherInvites(items)

	group := func(name, title, detail string) waitItem {
		return waitItem{Icon: waitIconGroup, Title: fmt.Sprintf(title, name), Detail: detail, Button: msgWaitOpenGroup, Href: "/admin/groups/" + name}
	}
	for _, g := range view {
		if !g.NotYetCreated && g.NotUsed {
			items = append(items, group(g.Name, msgWaitUnusedTitle, msgWaitUnusedDetail))
		}
	}
	if states, err := s.store.ListGroupSyncStates(ctx); err == nil {
		var bad []string
		for g := range s.feeds.feeds {
			if st, ok := states[g]; ok && st.Status != store.GroupSyncOK {
				bad = append(bad, g)
			}
		}
		sort.Strings(bad)
		for _, g := range bad {
			items = append(items, group(g, msgWaitFeedTitle, msgWaitFeedProbDetail))
		}
	}
	var incl []string
	for g := range s.feeds.feeds {
		if len(includes[g]) > 0 {
			incl = append(incl, g)
		}
	}
	sort.Strings(incl)
	for _, g := range incl {
		items = append(items, group(g, msgWaitIncludesTitle, msgWaitIncludesDetail))
	}
	if s.cfg.TOTPEnabled {
		for _, a := range s.totpAdminViews(ctx) {
			if !a.Enrolled {
				items = append(items, waitItem{Icon: waitIconAdmin, Title: fmt.Sprintf(msgWaitTOTPTitle, a.Email), Detail: msgWaitTOTPDetail, Button: msgWaitOpenTOTP, Href: "/admin/totp"})
			}
		}
	}

	now := s.now().In(s.tzloc())
	name := ""
	if id, ok := s.readSession(r, s.now()); ok {
		name = greetingName(id.Email)
	}
	v := &homeView{
		Date: now.Format("Monday 2 January"), Greeting: greeting(now, name),
		Search: msgHomeSearch, SearchBtn: msgHomeSearchButton,
		Tasks: []homeTask{
			{Key: "give", Title: msgTaskGive, Detail: msgTaskGiveDetail, Href: givePath},
			{Key: "check", Title: msgTaskCheck, Detail: msgTaskCheckDetail, Href: peoplePath},
			{Key: "invite", Title: msgTaskInvite, Detail: msgTaskInviteDtl, Href: "/admin/invitations/new"},
			{Key: "card", Title: msgTaskCard, Detail: msgTaskCardDetail, Href: "/admin/break/new"},
		},
		WaitingHead: msgHomeWaiting, Waiting: items, Nothing: msgHomeNothing,
		AppsHead: msgHomeApps,
	}
	apps := world.m.Sorted()
	v.AllApps = fmt.Sprintf(msgHomeAllApps, len(apps))
	if len(apps) < 2 {
		v.AllApps = msgHomeOneApp
	}
	for i, a := range apps {
		if i == homeApps {
			break
		}
		level := 0
		for _, row := range s.appBlock(world, a, false, nil, nil).Rows {
			if !row.Reach.Closed && row.Reach.Step.Level > level {
				level = row.Reach.Step.Level
			}
		}
		reach := s.reach(level)
		if reach.Closed {
			reach.Title = fmt.Sprintf(msgWaitClosedTitle, a.Label)
		} else {
			reach.Title = reach.Step.Who
		}
		v.Apps = append(v.Apps, homeApp{Name: a.Name, Label: a.Label, Reach: reach})
	}
	v.Sites, v.ReachIntro = s.routeAccess(), msgReachIntro
	s.renderAdmin(w, r, http.StatusOK, "admin_home", adminData{Title: navHome, Home: v})
}

// gatherInvites puts the invitations that have waited a week into one row
// where there are several, in the place of the first; one stays its own row,
// with its Resend.
func gatherInvites(items []waitItem) []waitItem {
	var addrs []string
	for _, it := range items {
		if it.waitingInvite != "" {
			addrs = append(addrs, it.waitingInvite)
		}
	}
	if len(addrs) < 2 {
		return items
	}
	shown := addrs
	if len(addrs) > 3 {
		shown = append(append([]string{}, addrs[:3]...), countWords(len(addrs)-3, "other", "others"))
	}
	out := make([]waitItem, 0, len(items))
	done := false
	for _, it := range items {
		if it.waitingInvite == "" {
			out = append(out, it)
			continue
		}
		if !done {
			done = true
			out = append(out, waitItem{Icon: waitIconInvite, Title: fmt.Sprintf(msgWaitInvitesTitle, capFirst(numberWord(len(addrs)))),
				Detail: fmt.Sprintf(msgWaitInvitesDetail, joinAnd(shown)), Button: msgWaitOpenInvitations, Href: "/admin/invitations"})
		}
	}
	return out
}

// inviteResendPath is the address Resend and Send again post to.
func inviteResendPath(id int64) string {
	return "/admin/invitations/" + strconv.FormatInt(id, 10) + "/resend"
}
