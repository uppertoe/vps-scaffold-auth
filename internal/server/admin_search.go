package server

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The admin search: one box in the shell that finds people, apps, groups
// and lists, and break-glass cards.
//
// Without a script, the box is a GET form whose results page,
// GET /admin/search?q=, always works. With one, /admin/search.js (written by
// hand, served from this host) shows the same results as the administrator
// types, from GET /admin/search.json?q=, and moves through them by keyboard.
// The admin pages' Content-Security-Policy allows that one script file and
// that one lookup by their exact addresses (adminCSP), and nothing inline
// beyond the hashed page scripts they already had.
//
// The search reads what the admin pages already read: the manifest and the
// cached role data in memory, the signed-in sessions in memory, and four
// store reads (the access log of the last 90 days, list memberships, groups
// and cards, and invitations). It is behind requireAdmin, like the rest of
// /admin/, so nobody else reaches any of it.

const (
	searchPath       = "/admin/search"
	searchJSONPath   = "/admin/search.json"
	searchScriptPath = "/admin/search.js"
	// searchCap is the most results of one kind listed together; a kind
	// with more offers Show all, which lists up to searchAllCap.
	searchCap    = 8
	searchAllCap = 100
	// searchMaxQuery bounds the query, in characters.
	searchMaxQuery = 100
	// searchSeenFor is how far back the access log is read for people.
	searchSeenFor = 90 * 24 * time.Hour
	// searchMembersRead bounds the list memberships read for one query.
	searchMembersRead = 500
)

// The kinds of result, in the order they are listed.
const (
	searchPeople = "people"
	searchApps   = "apps"
	searchGroups = "groups"
	searchCards  = "cards"
)

var searchKinds = []struct{ kind, head string }{
	{searchPeople, msgSearchHeadPeople},
	{searchApps, msgSearchHeadApps},
	{searchGroups, msgSearchHeadGroups},
	{searchCards, msgSearchHeadCards},
}

// searchScript is /admin/search.js. Its version, in the address the pages
// load it from, is a hash of its content, so a browser may keep it.
//
//go:embed static/search.js
var searchScript []byte

var searchScriptVersion, searchScriptIntegrity = func() (string, string) {
	sum := sha256.Sum256(searchScript)
	sri := sha512.Sum384(searchScript)
	return hex.EncodeToString(sum[:])[:16], "sha384-" + base64.StdEncoding.EncodeToString(sri[:])
}()

// searchItem is one result. Href is a path on this host, built here; the
// script assigns it only if it starts with /admin/.
type searchItem struct {
	Kind    string `json:"kind"` // person, app, group or card
	Name    string `json:"name"`
	Context string `json:"context"`
	Href    string `json:"href"`
	// Letters are a person's initials or an app's two letters, and Tile an
	// app's colour (tile-0 to tile-7).
	Letters string `json:"letters,omitempty"`
	Tile    string `json:"tile,omitempty"`
}

// searchGroup is the results of one kind: the first searchCap of Total,
// and More, the page that lists them all, when there are more.
type searchGroup struct {
	Kind     string       `json:"kind"`
	Head     string       `json:"head"`
	Items    []searchItem `json:"items"`
	Total    int          `json:"total"`
	More     string       `json:"more,omitempty"`
	MoreText string       `json:"moreText,omitempty"`
}

// searchResults is what both the page and search.json show. It is always
// an object, never a top-level array.
type searchResults struct {
	Query  string        `json:"q"`
	Open   *searchItem   `json:"open"`
	Groups []searchGroup `json:"groups"`
	Count  int           `json:"count"`
	// All is the results page for the query, and AllText its link.
	All     string `json:"all,omitempty"`
	AllText string `json:"allText,omitempty"`
}

// searchView is the results page.
type searchView struct {
	*searchResults
	Only                   string
	Label, Button, Start   string
	None, AllKinds, AllRef string
}

// searchQuery is the query as typed, trimmed, without control characters,
// and at most searchMaxQuery characters.
func searchQuery(r *http.Request) string {
	q := strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return -1
		}
		return c
	}, r.URL.Query().Get("q"))
	q = strings.TrimSpace(q)
	if rs := []rune(q); len(rs) > searchMaxQuery {
		q = strings.TrimSpace(string(rs[:searchMaxQuery]))
	}
	return q
}

// searchOnly is the one kind ?in= asks for, or empty for every kind.
func searchOnly(r *http.Request) string {
	in := r.URL.Query().Get("in")
	for _, k := range searchKinds {
		if k.kind == in {
			return in
		}
	}
	return ""
}

// handleAdminSearch is the results page, which works without a script.
func (s *Server) handleAdminSearch(w http.ResponseWriter, r *http.Request) {
	q, only := searchQuery(r), searchOnly(r)
	res, err := s.search(r.Context(), q, only)
	if err != nil {
		s.adminError(w, r)
		return
	}
	v := &searchView{searchResults: res, Only: only, Label: msgSearchLabel, Button: msgSearchButton, Start: msgSearchStart,
		None: fmt.Sprintf(msgSearchNone, q), AllKinds: msgSearchAllKinds, AllRef: searchHref(q, "")}
	s.renderAdmin(w, r, http.StatusOK, "admin_search", adminData{Title: msgSearchTitle, Search: v})
}

// handleAdminSearchJSON is the live results for search.js: the same
// results as the page, as data. It is read only by the page's own script:
// it carries no CORS headers, and a request a browser marks as coming from
// another site is refused.
func (s *Server) handleAdminSearchJSON(w http.ResponseWriter, r *http.Request) {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	res, err := s.search(r.Context(), searchQuery(r), "")
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	b, err := json.Marshal(res)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Write(b)
}

// handleAdminSearchScript serves search.js. Asked for at its current
// version, a browser may keep it for a year; at any other, it must ask
// again.
func (s *Server) handleAdminSearchScript(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/javascript; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	if r.URL.Query().Get("v") == searchScriptVersion {
		h.Set("Cache-Control", "private, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
	w.Write(searchScript)
}

// searchScriptSrc is the address the admin pages load search.js from.
func searchScriptSrc() string { return searchScriptPath + "?v=" + searchScriptVersion }

// adminCSP is the admin pages' Content-Security-Policy: the site-wide
// policy, the self-hosted fonts, and scripts limited to the page's own
// inline script (by its hash, when it has one) and search.js by its exact
// address, with the lookup limited to search.json by its exact address.
// The addresses are on the gateway's own origin (AUTH_PUBLIC_URL, which New
// refuses to start without); a host path source matches only that path, so
// the policy never falls back to 'self'.
func (s *Server) adminCSP(inline string) string {
	script, connect := s.adminOrigin+searchScriptPath, s.adminOrigin+searchJSONPath
	if inline != "" {
		script = scriptHash(inline) + " " + script
	}
	return s.csp + "; font-src 'self'; script-src " + script + "; connect-src " + connect
}

// publicOrigin is the scheme and host of AUTH_PUBLIC_URL, lowercased, or
// empty when config.ValidPublicURL refuses it: a URL that is not http or
// https, has no host, or has a wildcard, a user name or a character that
// would end a source of the Content-Security-Policy.
func publicOrigin(public string) string {
	u, err := url.Parse(public)
	if err != nil || config.ValidPublicURL(public) != nil {
		return ""
	}
	return u.Scheme + "://" + strings.ToLower(u.Host)
}

// searchHref is the results page for q, of one kind or (empty) all.
func searchHref(q, kind string) string {
	v := url.Values{"q": {q}}
	if kind != "" {
		v.Set("in", kind)
	}
	return searchPath + "?" + v.Encode()
}

// search finds q among the people, apps, groups and cards. only limits it
// to one kind and lists up to searchAllCap of it; empty lists up to
// searchCap of each.
func (s *Server) search(ctx context.Context, q, only string) (*searchResults, error) {
	res := &searchResults{Query: q, Groups: []searchGroup{}}
	if q == "" {
		return res, nil
	}
	needle := strings.ToLower(q)
	addr := normalizeEmail(q)
	exact := plainAddress(addr) && (only == "" || only == searchPeople)
	limit := searchCap
	if only != "" {
		limit = searchAllCap
	}
	groups, err := s.store.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	labels := map[string]string{}
	for _, g := range groups {
		labels[g.Name] = g.Name
		if g.Label != "" {
			labels[g.Name] = g.Label
		}
	}
	found := map[string][]searchItem{}
	if only == "" || only == searchPeople {
		people, err := s.searchPeople(ctx, needle, labels)
		if err != nil {
			return nil, err
		}
		if exact {
			res.Open = &searchItem{Kind: "person", Name: fmt.Sprintf(msgSearchOpen, addr), Context: msgSearchUnseen,
				Href: personHref(addr), Letters: initials(addr)}
			for i, p := range people {
				if p.Name == addr {
					res.Open.Context = p.Context
					people = append(people[:i], people[i+1:]...)
					break
				}
			}
		}
		found[searchPeople] = people
	}
	if only == "" || only == searchApps {
		found[searchApps] = s.searchApps(needle)
	}
	if only == "" || only == searchGroups {
		if found[searchGroups], err = s.searchGroups(ctx, needle, groups); err != nil {
			return nil, err
		}
	}
	if only == "" || only == searchCards {
		if found[searchCards], err = s.searchCards(ctx, needle); err != nil {
			return nil, err
		}
	}
	if res.Open != nil {
		res.Count++
	}
	for _, k := range searchKinds {
		items := found[k.kind]
		if len(items) == 0 {
			continue
		}
		g := searchGroup{Kind: k.kind, Head: k.head, Total: len(items), Items: items}
		if len(items) > limit {
			g.Items = items[:limit]
			if only == "" {
				g.More, g.MoreText = searchHref(q, k.kind), fmt.Sprintf(msgSearchShowAll, len(items))
			}
		}
		res.Count += len(g.Items)
		res.Groups = append(res.Groups, g)
	}
	res.All, res.AllText = searchHref(q, ""), fmt.Sprintf(msgSearchAllFor, q)
	return res, nil
}

// personHit is what the gateway knows of one address the query matches.
type personHit struct {
	email            string
	live             bool
	last             time.Time
	lists            []string
	direct, invited  string
	openInvite, rank bool
}

// searchPeople finds the addresses that contain needle: those signed in
// now, seen in the access log, on a list, given a role directly, or
// invited. An address that starts with the query is listed first, then
// those signed in, then by when they were last seen, then by address.
func (s *Server) searchPeople(ctx context.Context, needle string, labels map[string]string) ([]searchItem, error) {
	now := s.now()
	hits := map[string]*personHit{}
	hit := func(e string) *personHit {
		h := hits[e]
		if h == nil {
			h = &personHit{email: e}
			hits[e] = h
		}
		return h
	}
	match := func(e string) bool { return plainAddress(e) && strings.Contains(e, needle) }
	for _, x := range s.liveSessionsNow("", now) {
		if x.Kind != session.KindBreakGlass && match(x.Email) {
			hit(x.Email).live = true
		}
	}
	_, offset := now.In(s.tzloc()).Zone()
	seen, err := s.store.SummarisePeople(ctx, store.AccessFilter{Email: needle, Since: now.Add(-searchSeenFor)}, offset)
	if err != nil {
		return nil, err
	}
	for _, p := range seen {
		if match(p.Email) {
			if h := hit(p.Email); p.Last.After(h.last) {
				h.last = p.Last
			}
		}
	}
	members, err := s.store.FindGroupMembers(ctx, needle, searchMembersRead)
	if err != nil {
		return nil, err
	}
	for _, m := range members {
		if match(m.Email) && !authz.IsReservedGroup(m.Group) {
			h := hit(m.Email)
			h.lists = append(h.lists, labels[m.Group])
		}
	}
	for _, a := range s.roleData(ctx).assignments {
		if a.Kind == store.AssignPerson && match(a.Ref) && (a.Until.IsZero() || now.Before(a.Until)) {
			if h := hit(a.Ref); h.direct == "" {
				h.direct = s.appLabel(a.App)
			}
		}
	}
	invites, err := s.store.ListInvitations(ctx)
	if err != nil {
		return nil, err
	}
	for _, v := range invites {
		if !match(v.Email) {
			continue
		}
		if h := hit(v.Email); h.invited == "" || (!h.openInvite && v.Open(now)) {
			h.invited, h.openInvite = s.appLabel(v.App), v.Open(now)
		}
	}
	list := make([]*personHit, 0, len(hits))
	for _, h := range hits {
		h.rank = strings.HasPrefix(h.email, needle)
		list = append(list, h)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		switch {
		case a.rank != b.rank:
			return a.rank
		case a.live != b.live:
			return a.live
		case !a.last.Equal(b.last):
			return a.last.After(b.last)
		}
		return a.email < b.email
	})
	out := make([]searchItem, 0, len(list))
	for _, h := range list {
		out = append(out, searchItem{Kind: "person", Name: h.email, Context: s.personContext(h), Href: personHref(h.email), Letters: initials(h.email)})
	}
	return out, nil
}

// personContext is the line under a person: the first of signed in now,
// last seen, their lists, a role given directly, or an invitation.
func (s *Server) personContext(h *personHit) string {
	switch {
	case h.live:
		return msgSearchSignedIn
	case !h.last.IsZero():
		return fmt.Sprintf(msgSearchLastUsed, s.longDate(h.last))
	case len(h.lists) == 1:
		return fmt.Sprintf(msgSearchOnList, h.lists[0])
	case len(h.lists) > 1:
		return fmt.Sprintf(msgSearchOnLists, len(h.lists))
	case h.direct != "":
		return fmt.Sprintf(msgSearchDirect, h.direct)
	case h.invited != "":
		return fmt.Sprintf(msgSearchInvited, h.invited)
	}
	return ""
}

// appLabel is a declared app's label, or its name.
func (s *Server) appLabel(name string) string {
	if a, ok := s.appRoles.Apps[name]; ok && a.Label != "" {
		return a.Label
	}
	return name
}

// searchApps finds the declared apps whose name or label contains needle.
func (s *Server) searchApps(needle string) []searchItem {
	var out []searchItem
	for _, a := range s.appRoles.Sorted() {
		label := a.Label
		if label == "" {
			label = a.Name
		}
		if !strings.Contains(strings.ToLower(a.Name), needle) && !strings.Contains(strings.ToLower(label), needle) {
			continue
		}
		letters, tone := appTileParts(a.Name, label)
		out = append(out, searchItem{Kind: "app", Name: label, Context: strings.Join(a.Hosts, ", "),
			Href: "/admin/apps/" + url.PathEscape(a.Name), Letters: letters, Tile: fmt.Sprintf("tile-%d", tone)})
	}
	return out
}

// searchGroups finds the groups and lists whose name or label contains
// needle, and the domain groups with a domain that does.
func (s *Server) searchGroups(ctx context.Context, needle string, groups []store.Group) ([]searchItem, error) {
	domains := s.roleData(ctx).domains
	var hits []store.Group
	for _, g := range groups {
		if authz.IsReservedGroup(g.Name) {
			continue
		}
		ok := strings.Contains(strings.ToLower(g.Name), needle) || strings.Contains(strings.ToLower(g.Label), needle)
		for _, d := range domains[g.Name] {
			ok = ok || (g.Kind == store.GroupKindDomain && strings.Contains(d, needle))
		}
		if ok {
			hits = append(hits, g)
		}
	}
	if len(hits) == 0 {
		return nil, nil
	}
	counts, err := s.store.GroupMemberCounts(ctx)
	if err != nil {
		return nil, err
	}
	label := func(g store.Group) string {
		if g.Label != "" {
			return g.Label
		}
		return g.Name
	}
	sort.Slice(hits, func(i, j int) bool { return strings.ToLower(label(hits[i])) < strings.ToLower(label(hits[j])) })
	out := make([]searchItem, 0, len(hits))
	for _, g := range hits {
		it := searchItem{Kind: "group", Name: label(g), Href: "/admin/groups/" + url.PathEscape(g.Name)}
		switch _, fed := s.feedFor(g.Name); {
		case g.Kind == store.GroupKindDomain:
			var at []string
			for _, d := range domains[g.Name] {
				at = append(at, "@"+d)
			}
			it.Kind, it.Context = "domain", fmt.Sprintf(msgSearchDomain, joinOr(at))
		case fed:
			it.Context = msgSearchListFeed
		case counts[g.Name] == 0:
			it.Context = msgSearchListEmpty
		case counts[g.Name] == 1:
			it.Context = msgSearchListOne
		default:
			it.Context = fmt.Sprintf(msgSearchListN, counts[g.Name])
		}
		out = append(out, it)
	}
	return out, nil
}

// searchCards finds the break-glass cards whose location contains needle,
// those in use first.
func (s *Server) searchCards(ctx context.Context, needle string) ([]searchItem, error) {
	codes, err := s.store.ListBreakGlassCodes(ctx)
	if err != nil {
		return nil, err
	}
	var hits []store.BreakGlassCode
	for _, c := range codes {
		if strings.Contains(strings.ToLower(c.Label), needle) {
			hits = append(hits, c)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		ai, aj := hits[i].Status == store.BreakGlassActive, hits[j].Status == store.BreakGlassActive
		if ai != aj {
			return ai
		}
		return strings.ToLower(hits[i].Label) < strings.ToLower(hits[j].Label)
	})
	out := make([]searchItem, 0, len(hits))
	for _, c := range hits {
		it := searchItem{Kind: "card", Name: c.Label, Href: fmt.Sprintf("/admin/break/%d", c.ID)}
		switch {
		case c.Status != store.BreakGlassActive:
			it.Context = msgSearchCardGone
		case c.App == "":
			it.Context = msgSearchCardNone
		default:
			it.Context = fmt.Sprintf(msgSearchCardOpens, s.appLabel(c.App))
		}
		out = append(out, it)
	}
	return out, nil
}
