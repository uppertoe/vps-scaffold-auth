package server

import (
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// adminData carries everything the admin templates might need.
type adminData struct {
	Title   string
	Message string
	CSRF    string
	// Shell: the page being shown, its section (highlights its menu item)
	// and the section's sub-tabs, the signed-in administrator and their
	// initials, and a one-line confirmation of the action just taken.
	Active        string
	Section       string
	Nav           []navItem
	Tabs          []navTab
	TabsLabel     string
	AdminEmail    string
	AdminInitials string
	// Brand is the deployment's name (BRAND_NAME), under the sidebar's.
	Brand   string
	Notice  string
	Warning string
	// Group page: the group shown, so the menu marks Groups.
	OpenGroup string
	// Home page (admin_home.go).
	Home *homeView
	// Bulk add confirmation page.
	Bulk   *bulkPlan
	Groups []groupView
	// Groups page: the Organisation name cell of a group without one.
	NoOrgName string
	// GroupsText is the Groups pages' wording for a group's uses.
	GroupsText groupsCopy
	// Group page: the one group shown, and the wording of its name field.
	Group    *groupView
	NameText groupNameCopy
	Events   []store.BreakGlassEvent
	Settings settingsView
	// Break-glass cards: the list, the new-card form, one card's page, the
	// designs and the design editor (admin_cards.go, admin_designs.go).
	Cards    *cardsView
	NewCard  *newCardView
	CardPage *cardPageView
	Designs  *designsView
	DesignEd *designEditView
	// Admin two-factor page.
	TOTPEnabled bool
	TOTPAdmins  []totpAdminView
	TOTPPage    *totpPageView
	// Access-log page.
	FilterEmail string
	Access      *accessView
	// Admin-action audit page, and, filtered to one person (FilterEmail),
	// the line that says so and the link back to every action.
	AdminEvents                    []adminEventView
	AuditFor, AuditAll, AuditScope string
	// Access page, filtered to one person, with passkeys on.
	PasskeysOn   bool
	Passkeys     []passkeyRow
	PasskeyRenew string
	// PasskeyDeviceHeading heads the passkeys' Device column.
	PasskeyDeviceHeading string
	PasskeysRemoved      bool
	// App roles: the Apps page and one app's page. Script is a page's
	// inline script, allowed by its hash (see rolesScript).
	Apps   *appsView
	App    *appView
	Script template.JS
	// New group page.
	NewGroup *newGroupView
	// Invitations pages.
	Invites   *invitesView
	NewInvite *newInviteView
	// Access log, one person chosen: offer to sign them out everywhere.
	EndSessionsFor string
	SessionsEnded  bool
	// App feeds: the page, whether it is offered (which shows its menu
	// item), and the approvals waiting, counted on the menu item.
	Readers        *readersView
	ReadersOn      bool
	ReadersMenu    string
	ReadersWaiting int
	ReadersTitle   string
	// FeedsOn is whether GROUP_FEEDS names any feed, read from the
	// configuration with no query. The Groups pages mention feeds only then.
	FeedsOn bool
	// Sessions page.
	Sessions *sessionsView
	// People page: the search, or one person (admin_people.go).
	People *peopleView
	// Access log, one person chosen: the link to their sessions.
	SessionsLink *attentionLine
	// NoticeInPage: the page shows the notice itself, so the shell does not.
	NoticeInPage bool
	// The search: the shell's search box and the script that enhances it,
	// and the results page (admin_search.go).
	SearchBox searchBox
	Search    *searchView
	// The guided Give access flow (admin_give.go). Focus draws the page
	// without the sidebar, under the flow's own header.
	Give  *giveView
	Focus bool
}

// searchBox is the wording of the search boxes, with what search.js says
// to a screen reader, and the script's address and integrity.
type searchBox struct {
	Label, Side, Button, Phone      string
	Listbox, Count0, Count1, CountN string
	Src, Integrity                  string
}

var searchBoxWords = searchBox{
	Label: msgSearchLabel, Side: msgSearchSide, Button: msgSearchButton, Phone: msgSearchPhone,
	Listbox: msgSearchListbox, Count0: msgSearchCount0, Count1: msgSearchCount1, CountN: msgSearchCountN,
}

// when is the one way the admin pages write a moment: "3 Dec 2026, 10:02 am"
// in the display timezone (DISPLAY_TIMEZONE, default UTC).
func (s *Server) when(t time.Time) string {
	l := t.In(s.tzloc())
	return l.Format("2 Jan 2006, ") + strings.ToLower(l.Format("3:04 pm"))
}

// stamp is when as a <time> element, with the full UTC moment in its
// title, for a table cell or a line of the admin pages. It is built from
// the time alone, so it holds nothing anyone typed.
func (s *Server) stamp(t time.Time) template.HTML {
	u := t.UTC()
	return template.HTML(`<time datetime="` + u.Format(time.RFC3339) + `" title="` + u.Format("2006-01-02 15:04:05") + ` UTC">` + s.when(t) + `</time>`)
}

func (s *Server) tzloc() *time.Location {
	if s.loc == nil {
		return time.UTC
	}
	return s.loc
}

// totpAdminView is one configured admin's enrolment status on the 2FA page:
// whether they have an authenticator, whether they are the administrator
// viewing the page, and until when a setup code for them lasts.
type totpAdminView struct {
	Email     string
	Enrolled  bool
	Self      bool
	CodeUntil string
}

type settingsView struct {
	BreakGlassHours string
	NotifyEmails    string
	WebhookURL      string
	WebhookTimeout  string
	HasLogo         bool
	// CardsUsed shows the card settings and the logo's card clause once a
	// card has been made or the manifest declares a card role.
	CardsUsed bool
}

type groupView struct {
	Name    string
	Label   string
	Members []memberView
	// Unused: nothing outside the group's roles uses it: no break-glass
	// card targets it, no group includes it, and no setting or manifest
	// names it (see referencedGroups). NotUsed adds that it holds no role.
	Unused bool
	// Includes are the groups whose members this group also admits;
	// IncludedIn the groups that admit this group's members. IncludeOptions
	// are the other groups offered in the "include" menu.
	Includes       []string
	IncludedIn     []string
	IncludeOptions []string
	// Feed is set for a group filled from an endpoint.
	Feed *feedView
	// NotYetCreated: the feed is configured but has never answered, so the
	// group row does not exist yet; the first successful sync creates it.
	NotYetCreated bool
	// App roles (fillGroupRoles): the kind, a domain group's domains, whom
	// the group admits, and the app roles it holds.
	Kind      string
	Domains   []string
	Who       string
	Roles     []appRoleRef
	RoleCount int
	AppCount  int
	UsedBy    string
	// Org is a domain group's organisation name, and OrgText the field's
	// wording.
	Org     string
	OrgText orgNameCopy
	// AddressForm is a domain group's expected address form (empty for no
	// check), and AddressFormText the setting's wording.
	AddressForm     string
	AddressFormText addressFormCopy
	// Display is the group's label, or its name when it has none; Token
	// draws it as the app pages do, linked to its page.
	Display string
	Token   tokenView
	// AppLabels are the apps the group holds a role in.
	AppLabels []string
	// The groups of Includes, IncludedIn and IncludeOptions, by label.
	IncludeRefs, IncludedInRefs, OptionRefs []groupRef
	// HoldsText says that a group holding roles cannot be deleted.
	HoldsText string
	// Uses are the group's uses other than its roles: the groups that
	// include it and the apps it is fed to. NotUsed is set when the group
	// has no use at all.
	Uses    []groupUse
	NotUsed bool
	// ConfirmDomain is the domain whose removal is being confirmed
	// (?remove=domain), with the confirmation's wording.
	ConfirmDomain                           string
	ConfirmText, ConfirmButton, ConfirmKeep string
	// GiveHref opens the guided Give access flow for the group, and
	// GiveText is its button's label.
	GiveHref, GiveText string
}

// groupRef is a group named by its label, linked by its name.
type groupRef struct{ Name, Label string }

// feedView is a feed-filled group's source and last sync, for the Groups page.
type feedView struct {
	Host        string // host of the feed URL only; the path may carry secrets
	Status      string
	Detail      string
	LastAttempt template.HTML
	LastSuccess template.HTML
	// Since is the day of the last successful sync, as "9 November".
	Since   string
	Pending bool
	// The held change, exactly as it would be applied, and its hash (sent
	// back with Accept so only the change on screen can be accepted).
	PendingAdd    []string
	PendingRemove []string
	PendingHash   string
	// AutoAt is when the held change applies on its own; Kept, that an
	// administrator chose to keep the current members instead.
	AutoAt template.HTML
	Kept   bool
	// Retry is set while a failed fetch is waiting to be tried again.
	Retry *feedRetryView
}

// feedRetryView is a waiting retry, for the Groups page.
type feedRetryView struct {
	At, Next template.HTML
	Reason   string
	Left     int // attempts still to come
}

// memberView is one row of a group's member list. Permitted reports whether the
// address is known (knownRole: ADMIN_EMAILS, or a domain group's domains).
// A membership for an address it does not admit can still be live: on a host
// open to guests (an app whose User role is held by guests) the same address
// can sign in as a guest and the membership admits it to every group guard
// naming this group. The page marks such rows so an admin can see which
// memberships are live doors for strangers.
type memberView struct {
	Email     string
	Permitted bool
	// Guest marks an address that can sign in only as a guest: it is not
	// known, and it holds no app role (an address
	// that holds one signs in as a member; see session.KindMember). Only
	// such an address carries the "not staff" pill.
	Guest bool
	// AddedFrom is the address a feed made this one from, if it did.
	AddedFrom string
}

// adminEventView is one administrative-action row on the admin audit page.
type adminEventView struct {
	Time        template.HTML
	Actor       string
	Action      string
	ActionLabel string // plain-English name of Action
	Target      string
	TargetHref  string
	Detail      string
	ClientIP    string
	UserAgent   string
}

// adminActionLabels names each audited action for the audit page. An action
// missing here (from a newer build) is shown by its code.
var adminActionLabels = map[string]string{
	store.AdminActionBreakCreate:          "Card created",
	store.AdminActionBreakRevoke:          "Card withdrawn",
	store.AdminActionBreakRemint:          "Card replaced",
	store.AdminActionBreakMove:            "Card moved to an app",
	store.AdminActionCodeBranding:         "Card design changed",
	store.AdminActionCardDesign:           "Card given another design",
	store.AdminActionDesignCreate:         "Card design created",
	store.AdminActionDesignSave:           "Card design saved",
	store.AdminActionDesignDelete:         "Card design deleted",
	store.AdminActionGroupCreate:          "Group created",
	store.AdminActionGroupDelete:          "Group deleted",
	store.AdminActionGroupLabel:           "Group label changed",
	store.AdminActionGroupAddMember:       "Member added",
	store.AdminActionGroupRemoveMember:    "Member removed",
	store.AdminActionGroupIncludeAdd:      "Group included",
	store.AdminActionGroupIncludeRemove:   "Group no longer included",
	store.AdminActionGroupSync:            "Group synced from feed",
	store.AdminActionTOTPGenerate:         "Two-factor secret issued",
	store.AdminActionTOTPRemove:           "Two-factor removed",
	store.AdminActionTOTPSetupCode:        "Authenticator setup code created",
	store.AdminActionTOTPEnrol:            "Authenticator set up",
	store.AdminActionTOTPReplace:          "Authenticator replaced",
	store.AdminActionSessionsEnd:          "Signed out on every device",
	store.AdminActionSessionEnd:           "Signed out one session",
	store.AdminActionSessionsEndAll:       "Signed everyone out",
	store.AdminActionRestoreDetected:      restoreguard.MsgAuditLabel,
	store.AdminActionSettingsUpdate:       "Settings changed",
	store.AdminActionBrandingUpdate:       "Branding changed",
	store.AdminActionRoleGive:             "App role given",
	store.AdminActionRoleTake:             "App role taken away",
	store.AdminActionGroupDomainAdd:       "Domain added to a group",
	store.AdminActionGroupDomainRemove:    "Domain removed from a group",
	store.AdminActionMemberReaderApprove:  "App approved to read a group's members",
	store.AdminActionMemberReaderWithdraw: "App's approval to read a group's members withdrawn",
	store.AdminActionMemberReaderClear:    "App's approval to read a group's members cleared by the readers file",
	store.AdminActionInviteCreate:         "Invitation sent",
	store.AdminActionInviteResend:         "Invitation sent again",
	store.AdminActionInviteWithdraw:       "Invitation withdrawn",
	store.AdminActionInviteAccept:         "Invitation accepted",
	store.AdminActionGroupKeep:            "Feed change kept back",
	store.AdminActionPasskeysRemove:       "Passkeys removed",
}

func adminActionLabel(action string) string {
	if l, ok := adminActionLabels[action]; ok {
		return l
	}
	return action
}

// toAdminEventViews are the audit's rows, with the target and detail in
// words (auditText). w may be nil.
func (s *Server) toAdminEventViews(w *rolesWorld, es []store.AdminEvent) []adminEventView {
	out := make([]adminEventView, 0, len(es))
	for _, e := range es {
		t := s.auditText(w, e)
		out = append(out, adminEventView{
			Time:        s.stamp(e.CreatedAt),
			Actor:       e.Actor,
			Action:      e.Action,
			ActionLabel: adminActionLabel(e.Action),
			Target:      t.Target,
			TargetHref:  t.TargetHref,
			Detail:      t.Detail,
			ClientIP:    e.ClientIP,
			UserAgent:   e.UserAgent,
		})
	}
	return out
}

func loadAdminTemplates() (pages, error) {
	funcs := template.FuncMap{
		"apptile": appTile,
		// isaddr reports whether a value is a whole address, which the
		// "who" template links to the person.
		"isaddr": plainAddress,
	}
	base, err := template.New("admin_base.html").Funcs(funcs).ParseFS(templatesFS, "templates/admin_base.html", "templates/admin_roles_parts.html", "templates/admin_groups_css.html", "templates/admin_cards_parts.html")
	if err != nil {
		return nil, err
	}
	out := make(pages)
	for _, name := range []string{"admin_home", "admin_message", "admin_groups", "admin_group", "admin_bulk_add", "admin_codes", "admin_code_detail", "admin_card_new", "admin_designs", "admin_design", "admin_settings", "admin_totp", "admin_access", "admin_audit", "admin_apps", "admin_app", "admin_group_new", "admin_app_feeds", "admin_sessions", "admin_people", "admin_search", "admin_give"} {
		t, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := t.ParseFS(templatesFS, "templates/"+name+".html"); err != nil {
			return nil, err
		}
		out[name] = t
	}
	if err := addPages(out, base, adminInvitePages, "admin_invites_css.html"); err != nil {
		return nil, err
	}
	return out, nil
}

// renderAdmin renders an admin page with the relaxed (image-allowing) CSP and a
// fresh-or-existing CSRF token. The CSRF cookie is set before the status line.
func (s *Server) renderAdmin(w http.ResponseWriter, r *http.Request, status int, page string, data adminData) {
	t, ok := s.adminPages[page]
	if !ok {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if tok, err := s.sessions.EnsureCSRF(w, r, csrfTTL, s.now()); err == nil {
		data.CSRF = tok
	}
	data.Active = page
	if id, ok := s.readSession(r, s.now()); ok {
		data.AdminEmail = id.Email
		data.AdminInitials = initials(id.Email)
	}
	if data.Notice == "" && data.Warning == "" && !data.NoticeInPage {
		data.Notice, data.Warning = s.takeNotice(w, r)
	}
	data.FeedsOn = len(s.cfg.GroupFeeds) > 0
	if data.ReadersOn = s.readersOn(); data.ReadersOn {
		data.ReadersMenu = msgFeedsMenu
		if apps := s.waitingReaders(r.Context()); len(apps) > 0 {
			l := feedsWaitingLine(apps)
			data.ReadersWaiting, data.ReadersTitle = len(apps), l.Name+l.After
		}
	}
	data.TOTPEnabled = s.cfg.TOTPEnabled
	data.Section = adminSection(page, r.URL.Path)
	data.Nav = data.adminNav()
	data.Tabs, data.TabsLabel = data.adminTabs(page)
	data.Brand = s.cfg.BrandName
	// The admin pages are set in fonts served from this host (admin_shell.go),
	// and every one carries the search box, which search.js enhances.
	data.SearchBox = searchBoxWords
	data.SearchBox.Src, data.SearchBox.Integrity = searchScriptSrc(), searchScriptIntegrity
	w.Header().Set("Content-Security-Policy", s.adminCSP(string(data.Script)))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := t.ExecuteTemplate(w, "base", data); err != nil {
		fmt.Fprint(w, "internal error")
	}
}

func (s *Server) adminError(w http.ResponseWriter, r *http.Request) {
	s.renderAdmin(w, r, http.StatusInternalServerError, "admin_message", adminData{
		Title: "Something went wrong", Message: "The operation could not be completed.",
	})
}

// normalizeGroupName is authz.CanonicalGroupName: the form in which the store
// keeps and returns every list and group name.
func normalizeGroupName(s string) string {
	return authz.CanonicalGroupName(s)
}

func trimField(s string) string { return strings.TrimSpace(s) }

// hexOrDefault validates a "#rrggbb" colour, returning def if malformed.
func hexOrDefault(s, def string) string {
	s = strings.TrimSpace(s)
	if len(s) != 7 || s[0] != '#' {
		return def
	}
	for _, r := range s[1:] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return def
		}
	}
	return strings.ToLower(s)
}

// pdfFilename builds a safe download filename from a code label.
func pdfFilename(label string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(label) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_':
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	if name == "" {
		name = "break-glass"
	}
	return name + ".pdf"
}
