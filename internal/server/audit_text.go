package server

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The admin audit's Target and Detail columns, in words. The store keeps each
// event as it was recorded (an app and role as "app:role", a card as
// "code#4", a setting as "ttl=8h notify_emails=1 webhook=false"); auditText
// says the same thing in words when the page is drawn, so older events read
// alike. Anything it does not recognise is shown as recorded.

// The Detail column's words. DRAFTS awaiting the owner's approval.
const (
	msgAuditSettings      = "Card sessions last %s; card-use emails go to %s"
	msgAuditSettingsNow   = "Card sessions last %s"
	msgAuditWebhook       = "; a webhook is called"
	msgAuditSettingsWhat  = "Break-glass settings"
	msgAuditLogo          = "The site logo"
	msgAuditCardOpens     = "Opens %s as %s"
	msgAuditCardAt        = ", at %s"
	msgAuditDesign        = "The design %s"
	msgAuditPrinted       = "Printed at %s"
	msgAuditSessions      = "%d sessions"
	msgAuditSession1      = "1 session"
	msgAuditPasskeys      = "%d passkeys"
	msgAuditPasskey1      = "1 passkey"
	msgAuditOn            = "On %s"
	msgAuditKindDomain    = "An organisation"
	msgAuditKindList      = "A list"
	msgAuditHolderList    = "the list %s"
	msgAuditHolderDomain  = "everyone in %s"
	msgAuditHolderNetwork = "the %s"
	msgAuditHolderGuests  = "anyone who signs up"
	msgAuditUntil         = "%s, until %s"
	msgAuditSynced        = "%d added, %d removed"
)

// auditRow is an event's Target and Detail, in words, with a link for the
// target where it has a page.
type auditRow struct {
	Target, TargetHref, Detail string
}

// auditText says an event's target and detail in words. w may be nil (the
// role data could not be read); the names are then shown as recorded.
func (s *Server) auditText(w *rolesWorld, e store.AdminEvent) auditRow {
	row := auditRow{Target: e.Target, Detail: e.Detail}
	group := func(name string) string {
		if w != nil {
			return w.groupLabel(name)
		}
		return name
	}
	groupTarget := func() {
		if authz.ValidGroupName(e.Target) && w != nil {
			if _, ok := w.groups[e.Target]; ok {
				row.TargetHref = "/admin/groups/" + e.Target
			}
		}
		row.Target = group(e.Target)
	}
	appRole := func() {
		app, role, ok := strings.Cut(e.Target, ":")
		if !ok {
			return
		}
		if a, known := s.appRoles.Apps[app]; known {
			row.Target, row.TargetHref = a.Label+": "+roleLabel(a, role), "/admin/apps/"+app
		}
	}
	untilSplit := func(d string) string {
		if who, until, ok := strings.Cut(d, " until "); ok {
			return fmt.Sprintf(msgAuditUntil, who, until)
		}
		return d
	}

	switch e.Action {
	case store.AdminActionSettingsUpdate:
		if e.Target == "break_glass" {
			row.Target, row.Detail = msgAuditSettingsWhat, settingsWords(e.Detail)
		}
	case store.AdminActionBrandingUpdate:
		if e.Target == "global" {
			row.Target, row.Detail = msgAuditLogo, ""
		}
	case store.AdminActionBreakRevoke, store.AdminActionBreakRemint:
		// Recorded as "code#4" with the card's label as the detail.
		if id, ok := strings.CutPrefix(e.Target, "code#"); ok && e.Detail != "" {
			row.Target, row.Detail = e.Detail, ""
			if _, err := strconv.ParseInt(id, 10, 64); err == nil {
				row.TargetHref = "/admin/break/" + id
			}
		}
	case store.AdminActionBreakCreate:
		kv := keyValues(e.Detail)
		if app, ok := kv["app"]; ok {
			label, role := app, kv["role"]
			if a, known := s.appRoles.Apps[app]; known {
				label, role = a.Label, roleLabel(a, role)
			}
			if role == "" {
				role = "User"
			}
			row.Detail = fmt.Sprintf(msgAuditCardOpens, label, role)
			if p := kv["page"]; p != "" && p != "/" {
				row.Detail += fmt.Sprintf(msgAuditCardAt, p)
			}
		}
	case store.AdminActionCardDesign:
		if d, ok := strings.CutPrefix(e.Detail, "design="); ok {
			row.Detail = fmt.Sprintf(msgAuditDesign, d)
		}
	case store.AdminActionDesignCreate, store.AdminActionDesignSave:
		if size, ok := strings.CutPrefix(e.Detail, "size="); ok {
			row.Detail = fmt.Sprintf(msgAuditPrinted, size)
		}
	case store.AdminActionSessionsEndAll, store.AdminActionRestoreDetected:
		if n, err := strconv.Atoi(e.Detail); err == nil {
			row.Detail = counted(n, msgAuditSession1, msgAuditSessions)
		}
	case store.AdminActionPasskeysRemove:
		if n, err := strconv.Atoi(e.Detail); err == nil {
			row.Detail = counted(n, msgAuditPasskey1, msgAuditPasskeys)
		}
	case store.AdminActionSessionEnd:
		if e.Detail != "" {
			row.Detail = fmt.Sprintf(msgAuditOn, e.Detail)
		}
	case store.AdminActionRoleGive, store.AdminActionRoleTake:
		appRole()
		kind, rest, _ := strings.Cut(e.Detail, " ")
		ref, until, hasUntil := strings.Cut(rest, " until ")
		switch kind {
		case store.AssignPerson:
			row.Detail = ref
		case store.AssignList:
			row.Detail = fmt.Sprintf(msgAuditHolderList, group(ref))
		case store.AssignDomainGroup:
			row.Detail = fmt.Sprintf(msgAuditHolderDomain, group(ref))
		case store.AssignNetwork:
			row.Detail = fmt.Sprintf(msgAuditHolderNetwork, s.networkLabel(ref))
		case store.AssignGuests:
			row.Detail = msgAuditHolderGuests
		}
		if hasUntil && row.Detail != e.Detail {
			row.Detail = fmt.Sprintf(msgAuditUntil, row.Detail, until)
		}
	case store.AdminActionInviteCreate, store.AdminActionInviteResend, store.AdminActionInviteWithdraw, store.AdminActionInviteAccept:
		appRole()
		row.Detail = untilSplit(e.Detail)
	case store.AdminActionMemberReaderApprove, store.AdminActionMemberReaderWithdraw, store.AdminActionMemberReaderClear:
		if a, known := s.appRoles.Apps[e.Target]; known {
			row.Target, row.TargetHref = a.Label, "/admin/apps/"+e.Target
		}
		row.Detail = group(e.Detail)
	case store.AdminActionGroupCreate:
		groupTarget()
		switch e.Detail {
		case store.GroupKindDomain:
			row.Detail = msgAuditKindDomain
		case store.GroupKindList:
			row.Detail = msgAuditKindList
		}
	case store.AdminActionGroupSync:
		groupTarget()
		var add, remove int
		if n, _ := fmt.Sscanf(e.Detail, "added %d, removed %d", &add, &remove); n == 2 {
			_, rest, _ := strings.Cut(e.Detail, fmt.Sprintf("removed %d", remove))
			row.Detail = fmt.Sprintf(msgAuditSynced, add, remove) + rest
		}
	case store.AdminActionGroupIncludeAdd, store.AdminActionGroupIncludeRemove:
		groupTarget()
		row.Detail = group(e.Detail)
	case store.AdminActionGroupDelete, store.AdminActionGroupLabel, store.AdminActionGroupAddMember, store.AdminActionGroupRemoveMember,
		store.AdminActionGroupDomainAdd, store.AdminActionGroupDomainRemove, store.AdminActionGroupOrg, store.AdminActionGroupAddressForm,
		store.AdminActionGroupKeep:
		groupTarget()
		if e.Action == store.AdminActionGroupDomainAdd || e.Action == store.AdminActionGroupDomainRemove {
			row.Detail = "@" + strings.TrimPrefix(e.Detail, "@")
		}
	}
	return row
}

// settingsWords says the break-glass settings event's detail,
// "ttl=8h notify_emails=1 webhook=false", in words.
func settingsWords(d string) string {
	kv := keyValues(d)
	ttl, ok1 := kv["ttl"]
	n, err := strconv.Atoi(kv["notify_emails"])
	if ok1 && err != nil && kv["notify_emails"] == "" {
		// The event of a release that no longer emails card use.
		out := fmt.Sprintf(msgAuditSettingsNow, durationWords(strings.TrimSuffix(ttl, "h")))
		if kv["webhook"] == "true" {
			out += msgAuditWebhook
		}
		return out
	}
	if !ok1 || err != nil {
		return d
	}
	out := fmt.Sprintf(msgAuditSettings, durationWords(strings.TrimSuffix(ttl, "h")), counted(n, "1 address", "%d addresses"))
	if n == 0 {
		out = fmt.Sprintf(msgAuditSettings, durationWords(strings.TrimSuffix(ttl, "h")), "no address")
	}
	if kv["webhook"] == "true" {
		out += msgAuditWebhook
	}
	return out
}

// durationWords is a number of hours ("8", "0.5") in words: "8 hours",
// "1 hour", "30 minutes".
func durationWords(hours string) string {
	h, err := strconv.ParseFloat(hours, 64)
	if err != nil {
		return hours + " hours"
	}
	if h == float64(int(h)) {
		return counted(int(h), "1 hour", "%d hours")
	}
	return counted(int(h*60+0.5), "1 minute", "%d minutes")
}

// counted is one when n is 1, and many with n otherwise.
func counted(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return fmt.Sprintf(many, n)
}

var keyValue = regexp.MustCompile(`(\w+)=(\S*)`)

// keyValues reads "a=1 b=2" into a map.
func keyValues(d string) map[string]string {
	out := map[string]string{}
	for _, m := range keyValue.FindAllStringSubmatch(d, -1) {
		out[m[1]] = m[2]
	}
	return out
}
