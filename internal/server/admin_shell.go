package server

import (
	"embed"
	"hash/fnv"
	"html/template"
	"net/http"
	"strings"
	"unicode"
)

// The admin shell: the sidebar's six sections and the Settings gear, the
// sub-tabs of the section shown, the administrator's initials, the app
// tiles, and the self-hosted fonts the admin pages are set in.

// Shell wording. Every label here is shown in the sidebar or as a sub-tab.
const (
	navHome     = "Home"
	navPeople   = "People"
	navApps     = "Apps"
	navGroups   = "Groups"
	navCards    = "Break-glass cards"
	navActivity = "Activity"
	navSettings = "Settings"

	tabFindPerson  = "Find a person"
	tabInvitations = "Invitations"
	tabSessions    = "Sessions"
	tabAllGroups   = "All groups"
	tabNewGroup    = "New group"
	tabCards       = "Cards"
	tabDesigns     = "Card designs"
	tabAccessLog   = "Access log"
	tabAdminAudit  = "Admin audit"
	tabGeneral     = "General"
	tabAdmin2FA    = "Admin 2FA"
)

// The sections, by key.
const (
	secHome     = "home"
	secPeople   = "people"
	secApps     = "apps"
	secGroups   = "groups"
	secCards    = "cards"
	secActivity = "activity"
	secSettings = "settings"
)

// pageSections places each admin page in its section.
var pageSections = map[string]string{
	"admin_home":        secHome,
	"admin_people":      secPeople,
	"admin_invites":     secPeople,
	"admin_invite_new":  secPeople,
	"admin_sessions":    secPeople,
	"admin_apps":        secApps,
	"admin_app":         secApps,
	"admin_groups":      secGroups,
	"admin_group":       secGroups,
	"admin_group_new":   secGroups,
	"admin_bulk_add":    secGroups,
	"admin_codes":       secCards,
	"admin_code_detail": secCards,
	"admin_card_new":    secCards,
	"admin_designs":     secCards,
	"admin_design":      secCards,
	"admin_access":      secActivity,
	"admin_audit":       secActivity,
	"admin_settings":    secSettings,
	"admin_totp":        secSettings,
	"admin_app_feeds":   secSettings,
	"admin_give":        secHome,
}

// pathSections places a page that belongs to no one section (the message
// page) by the address it answers.
var pathSections = []struct{ prefix, section string }{
	{"/admin/people", secPeople},
	{"/admin/invitations", secPeople},
	{"/admin/sessions", secPeople},
	{"/admin/apps", secApps},
	{"/admin/groups", secGroups},
	{"/admin/break", secCards},
	{"/admin/access", secActivity},
	{"/admin/audit", secActivity},
	{"/admin/settings", secSettings},
	{"/admin/branding", secSettings},
	{"/admin/totp", secSettings},
	{"/admin/app-feeds", secSettings},
	{"/admin/member-readers", secSettings},
}

// adminSection is the section an admin page belongs to; empty for none.
func adminSection(page, path string) string {
	if s, ok := pageSections[page]; ok {
		return s
	}
	if path == "/admin/" {
		return secHome
	}
	for _, p := range pathSections {
		if path == p.prefix || strings.HasPrefix(path, p.prefix+"/") {
			return p.section
		}
	}
	return ""
}

// navItem is one of the sidebar's sections.
type navItem struct {
	Key, Label, Href string
	Current          bool
	Count            int
	Title            string
}

// adminNav is the sidebar: the six sections, with the current one marked.
// Home carries the count of app feeds waiting, as the gear does.
func (d *adminData) adminNav() []navItem {
	items := []navItem{
		{Key: secHome, Label: navHome, Href: "/admin/"},
		{Key: secPeople, Label: navPeople, Href: peoplePath},
		{Key: secApps, Label: navApps, Href: "/admin/apps"},
		{Key: secGroups, Label: navGroups, Href: "/admin/groups"},
		{Key: secCards, Label: navCards, Href: "/admin/break"},
		{Key: secActivity, Label: navActivity, Href: "/admin/access"},
	}
	for i := range items {
		items[i].Current = items[i].Key == d.Section
	}
	items[0].Count, items[0].Title = d.ReadersWaiting, d.ReadersTitle
	return items
}

// navTab is one sub-tab. Current is "page" on the tab's own page, "true" on
// a page within it (a card under Cards), and empty otherwise.
type navTab struct {
	Label, Href string
	Current     string
	Count       int
	Title       string
}

// tab builds a sub-tab: the page it is, and the pages within it.
func tab(label, href, page string, own string, within ...string) navTab {
	t := navTab{Label: label, Href: href}
	if page == own {
		t.Current = "page"
	}
	for _, w := range within {
		if page == w {
			t.Current = "true"
		}
	}
	return t
}

// adminTabs are the sub-tabs of a section, and the name of their list.
func (d *adminData) adminTabs(page string) ([]navTab, string) {
	switch d.Section {
	case secPeople:
		return []navTab{
			tab(tabFindPerson, peoplePath, page, "admin_people"),
			tab(tabInvitations, "/admin/invitations", page, "admin_invites", "admin_invite_new"),
			tab(tabSessions, "/admin/sessions", page, "admin_sessions"),
		}, navPeople
	case secGroups:
		return []navTab{
			tab(tabAllGroups, "/admin/groups", page, "admin_groups", "admin_group", "admin_bulk_add"),
			tab(tabNewGroup, "/admin/groups/new", page, "admin_group_new"),
		}, navGroups
	case secCards:
		return []navTab{
			tab(tabCards, "/admin/break", page, "admin_codes", "admin_code_detail", "admin_card_new"),
			tab(tabDesigns, "/admin/break/designs", page, "admin_designs", "admin_design"),
		}, navCards
	case secActivity:
		return []navTab{
			tab(tabAccessLog, "/admin/access", page, "admin_access"),
			tab(tabAdminAudit, "/admin/audit", page, "admin_audit"),
		}, navActivity
	case secSettings:
		ts := []navTab{tab(tabGeneral, "/admin/settings", page, "admin_settings")}
		if d.TOTPEnabled {
			ts = append(ts, tab(tabAdmin2FA, "/admin/totp", page, "admin_totp"))
		}
		if d.ReadersOn {
			f := tab(d.ReadersMenu, "/admin/app-feeds", page, "admin_app_feeds")
			f.Count, f.Title = d.ReadersWaiting, d.ReadersTitle
			ts = append(ts, f)
		}
		if len(ts) < 2 {
			return nil, ""
		}
		return ts, navSettings
	}
	return nil, ""
}

// initials are the two letters of an address's avatar: the first letters
// of the first two words of its local part ("jo.smith" is JS), or its
// first two letters.
func initials(email string) string {
	local, _, _ := strings.Cut(email, "@")
	words := strings.FieldsFunc(local, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	var out []rune
	switch {
	case len(words) >= 2:
		out = []rune{[]rune(words[0])[0], []rune(words[1])[0]}
	case len(words) == 1:
		out = []rune(words[0])
		if len(out) > 2 {
			out = out[:2]
		}
	}
	return strings.ToUpper(string(out))
}

// appTileTones is the number of app tile colours (tile-0 to tile-7 in
// admin_base.html). Each pairs a fill with text of 4.5:1 or better.
const appTileTones = 8

// appTile draws an app's tile: two letters on a colour picked from the
// app's name, so the same app has the same tile on every page.
func appTile(name, label string) template.HTML {
	letters, tone := appTileParts(name, label)
	return template.HTML(`<span class="apptile tile-` + string(rune('0'+tone)) + `" aria-hidden="true">` +
		template.HTMLEscapeString(letters) + `</span>`)
}

// appTileParts are an app tile's two letters and its colour, 0 to
// appTileTones-1.
func appTileParts(name, label string) (string, int) {
	h := fnv.New32a()
	h.Write([]byte(name))
	if label == "" {
		label = name
	}
	return tileLetters(label), int(h.Sum32() % appTileTones)
}

// tileLetters are an app's two letters: the first letters of its first two
// words ("Roster insights" is Ri), of its two halves in camel case
// ("NeverDrugs" is Nd), or its first two letters ("Planka" is Pl).
func tileLetters(label string) string {
	var words [][]rune
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, cur)
			cur = nil
		}
	}
	for _, r := range label {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsDigit(r):
			flush()
		case unicode.IsUpper(r) && len(cur) > 0 && unicode.IsLower(cur[len(cur)-1]):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	var out []rune
	switch {
	case len(words) >= 2:
		out = []rune{words[0][0], words[1][0]}
	case len(words) == 1:
		out = words[0]
		if len(out) > 2 {
			out = out[:2]
		}
	default:
		return "?"
	}
	out[0] = unicode.ToUpper(out[0])
	for i := 1; i < len(out); i++ {
		out[i] = unicode.ToLower(out[i])
	}
	return string(out)
}

// The admin pages' fonts, served from this host: the Content-Security-Policy
// allows fonts from 'self' only, and the gateway makes no request elsewhere.
// See static/fonts/VENDOR.md for their sources and licences.
//
//go:embed static/fonts/*.woff2
var adminFonts embed.FS

// handleAdminFont serves one of the admin fonts. The files never change
// under a name (a new version takes a new name), so a browser may keep them.
func (s *Server) handleAdminFont(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !strings.HasSuffix(name, ".woff2") || strings.ContainsAny(name, "/\\") {
		http.NotFound(w, r)
		return
	}
	b, err := adminFonts.ReadFile("static/fonts/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "font/woff2")
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	w.Write(b)
}
