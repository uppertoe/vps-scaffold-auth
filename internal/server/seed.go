// Seeding a lab or test deployment from a file (the gateway's -seed flag).

package server

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
	"github.com/uppertoe/vps-scaffold-auth/internal/totp"
)

// seedTOTPMinBytes is the shortest authenticator secret the seed takes.
const seedTOTPMinBytes = 20

// SeedActor is the actor of every admin-log record the seed writes, so a
// seeded deployment shows as seeded on the Audit page.
const SeedActor = "seed command"

// SeedFile is what -seed reads: a JSON document with any of these sections.
// The seed adds what the file names and is missing, and changes what
// differs; it never removes anything the file does not name, so running it
// twice leaves the same state. See security/app-identity-contract.md.
type SeedFile struct {
	DomainGroups []SeedDomainGroup `json:"domain_groups"`
	Lists        []SeedList        `json:"lists"`
	People       []SeedPerson      `json:"people"`
	Grants       []SeedGrant       `json:"grants"`
	AdminTOTP    []SeedTOTP        `json:"admin_totp"`
}

// SeedDomainGroup is a domain group: everyone at its domains.
type SeedDomainGroup struct {
	Name    string   `json:"name"` // made from Label, as the New group page makes it, when empty
	Label   string   `json:"label"`
	Domains []string `json:"domains"`
}

// SeedList is a list kept by hand, and its members.
type SeedList struct {
	Name    string   `json:"name"` // made from Label when empty
	Label   string   `json:"label"`
	Members []string `json:"members"`
}

// SeedPerson is one address, the lists it is on and the roles it holds in
// its own name: a shorthand for list members and person grants.
type SeedPerson struct {
	Email string           `json:"email"`
	Lists []string         `json:"lists"`
	Roles []SeedPersonRole `json:"roles"`
}

// SeedPersonRole is a role a SeedPerson holds.
type SeedPersonRole struct {
	App   string `json:"app"`
	Role  string `json:"role"`
	Until string `json:"until"` // the last day held, 2006-01-02, in DISPLAY_TIMEZONE; empty for none
}

// SeedGrant gives an app role to a holder. Kind is person, list, domain,
// guests or network; Ref is the address, the list's or domain group's name,
// or the network's name in NETWORK_RANGES, and is empty for guests. Until is
// for a person only.
type SeedGrant struct {
	App   string `json:"app"`
	Role  string `json:"role"`
	Kind  string `json:"kind"`
	Ref   string `json:"ref"`
	Until string `json:"until"`
}

// SeedTOTP is an administrator's authenticator secret, in base32.
type SeedTOTP struct {
	Email  string `json:"email"`
	Secret string `json:"secret"`
}

// ParseSeedFile reads a seed file. A field it does not know is refused, so
// a misspelt section is not silently skipped.
func ParseSeedFile(r io.Reader) (*SeedFile, error) {
	data, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f SeedFile
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("seed file: %w", err)
	}
	if dec.More() {
		return nil, errors.New("seed file: more than one JSON document")
	}
	return &f, nil
}

// seedGrantKinds maps a seed file's kind to the store's.
var seedGrantKinds = map[string]string{
	"person":  store.AssignPerson,
	"list":    store.AssignList,
	"domain":  store.AssignDomainGroup,
	"guests":  store.AssignGuests,
	"network": store.AssignNetwork,
}

// seedGrant is a grant checked against the file and the manifest.
type seedGrant struct {
	app *roles.App
	a   store.RoleAssignment
	src string // how the file names it, for errors and the log
}

// seedPlan is a seed file checked against itself, the configuration and the
// manifest, before anything is written.
type seedPlan struct {
	domainGroups []SeedDomainGroup // names and domains normalised
	lists        []SeedList        // names normalised; members from lists and people
	grants       []seedGrant
	totp         []SeedTOTP
}

// SeedResult counts what a seed changed.
type SeedResult struct {
	Changes int
}

// Seed applies a seed file. Every entry is checked first as the admin pages
// check it (group names, domains and public email providers, addresses,
// the manifest's apps and roles, card roles, networks, end dates and
// authenticator secrets), and a file with any fault changes nothing. The
// changes are then made in an order that lets the staff-only list rules
// (G34) apply as they do on the pages: domain groups and lists, the grants
// that decide who is staff, list members, then the grants to lists. A rule
// that refuses a change there stops the seed; what was made before it stays,
// and a corrected file can be run again. Every change is logged without
// secrets and recorded in the admin log under SeedActor. No email is sent.
func (s *Server) Seed(ctx context.Context, f *SeedFile) (SeedResult, error) {
	p, err := s.planSeed(f)
	if err != nil {
		return SeedResult{}, err
	}
	run := &seedRun{s: s}
	steps := []func(context.Context, *seedPlan) error{
		run.domainGroups,
		run.lists,
		func(ctx context.Context, p *seedPlan) error { return run.grants(ctx, p, false) },
		run.members,
		func(ctx context.Context, p *seedPlan) error { return run.grants(ctx, p, true) },
		run.adminTOTP,
	}
	for _, step := range steps {
		s.forgetRoles()
		if err := step(ctx, p); err != nil {
			return SeedResult{Changes: run.changes}, err
		}
	}
	s.forgetRoles()
	return SeedResult{Changes: run.changes}, nil
}

// planSeed checks everything that does not depend on the database.
func (s *Server) planSeed(f *SeedFile) (*seedPlan, error) {
	p := &seedPlan{}
	groupName := func(name, label, where string) (string, error) {
		n := normalizeGroupName(name)
		if n == "" {
			n = groupSlug(label)
		}
		switch {
		case n == "new" || authz.IsReservedGroup(n):
			return "", fmt.Errorf("%s: the name %q is reserved", where, n)
		case !authz.ValidGroupName(n):
			return "", fmt.Errorf("%s: %q is not a usable group name (lowercase letters, numbers, hyphens and underscores)", where, n)
		}
		return n, nil
	}
	kinds := map[string]string{}
	for i, g := range f.DomainGroups {
		where := fmt.Sprintf("domain_groups[%d]", i)
		name, err := groupName(g.Name, g.Label, where)
		if err != nil {
			return nil, err
		}
		if kinds[name] != "" {
			return nil, fmt.Errorf("%s: the group %q is named twice", where, name)
		}
		kinds[name] = store.GroupKindDomain
		out := SeedDomainGroup{Name: name, Label: clampLabel(g.Label)}
		for _, raw := range g.Domains {
			d, err := store.NormalizeDomain(raw)
			if err != nil {
				return nil, fmt.Errorf("%s: %q is not an email domain", where, raw)
			}
			if store.IsWebmailDomain(d) {
				return nil, fmt.Errorf("%s: %s is a public email provider and cannot be a domain rule", where, d)
			}
			if !slices.Contains(out.Domains, d) {
				out.Domains = append(out.Domains, d)
			}
		}
		if len(out.Domains) == 0 {
			return nil, fmt.Errorf("%s: a domain group needs at least one domain", where)
		}
		p.domainGroups = append(p.domainGroups, out)
	}
	listAt := map[string]int{}
	addMember := func(list, raw, where string) error {
		e := normalizeEmail(raw)
		if !plainAddress(e) {
			return fmt.Errorf("%s: %q is not an email address", where, raw)
		}
		i, ok := listAt[list]
		if !ok {
			return fmt.Errorf("%s: no list named %q in the file", where, list)
		}
		if !slices.Contains(p.lists[i].Members, e) {
			p.lists[i].Members = append(p.lists[i].Members, e)
		}
		return nil
	}
	for i, l := range f.Lists {
		where := fmt.Sprintf("lists[%d]", i)
		name, err := groupName(l.Name, l.Label, where)
		if err != nil {
			return nil, err
		}
		if kinds[name] != "" {
			return nil, fmt.Errorf("%s: the group %q is named twice", where, name)
		}
		kinds[name] = store.GroupKindList
		listAt[name] = len(p.lists)
		p.lists = append(p.lists, SeedList{Name: name, Label: clampLabel(l.Label)})
		for _, m := range l.Members {
			if err := addMember(name, m, where); err != nil {
				return nil, err
			}
		}
	}
	var grants []SeedGrant
	for i, pe := range f.People {
		where := fmt.Sprintf("people[%d]", i)
		for _, l := range pe.Lists {
			if err := addMember(normalizeGroupName(l), pe.Email, where); err != nil {
				return nil, err
			}
		}
		for _, r := range pe.Roles {
			grants = append(grants, SeedGrant{App: r.App, Role: r.Role, Kind: "person", Ref: pe.Email, Until: r.Until})
		}
	}
	grants = append(grants, f.Grants...)
	seen := map[string]bool{}
	for i, g := range grants {
		where := fmt.Sprintf("grant %s %s to %s %s", g.App, g.Role, g.Kind, g.Ref)
		if i >= len(grants)-len(f.Grants) {
			where = fmt.Sprintf("grants[%d]", i-(len(grants)-len(f.Grants)))
		}
		sg, err := s.planGrant(g, kinds, where)
		if err != nil {
			return nil, err
		}
		key := sg.a.App + "|" + sg.a.Role + "|" + sg.a.Kind + "|" + sg.a.Ref
		if seen[key] {
			return nil, fmt.Errorf("%s: the same grant is named twice", where)
		}
		seen[key] = true
		p.grants = append(p.grants, sg)
	}
	for i, t := range f.AdminTOTP {
		where := fmt.Sprintf("admin_totp[%d]", i)
		e := normalizeEmail(t.Email)
		if !slices.Contains(s.cfg.AdminEmails, e) {
			return nil, fmt.Errorf("%s: %q is not in ADMIN_EMAILS", where, t.Email)
		}
		if slices.ContainsFunc(p.totp, func(x SeedTOTP) bool { return x.Email == e }) {
			return nil, fmt.Errorf("%s: %s is named twice", where, e)
		}
		secret := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(t.Secret), " ", ""))
		// 160 bits, as RFC 4226 recommends and as -totp-enroll and the admin
		// door generate; the admin step itself accepts a shorter key.
		key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(secret, "="))
		if err != nil || len(key) < seedTOTPMinBytes {
			return nil, fmt.Errorf("%s: the secret is not base32 of at least %d bytes (160 bits)", where, seedTOTPMinBytes)
		}
		if _, err := totp.GenerateCode(secret, time.Now()); err != nil {
			return nil, fmt.Errorf("%s: the secret cannot make a code", where)
		}
		p.totp = append(p.totp, SeedTOTP{Email: e, Secret: secret})
	}
	return p, nil
}

// planGrant checks a grant against the manifest and the file: the app and
// role are declared and the role is not a card role, the holder fits its
// kind, and an end date is a person's and has not passed (personChange).
// Whether the holder exists, and the staff-only list rule, are checked again
// when the grant is made (giveRefusal).
func (s *Server) planGrant(g SeedGrant, kinds map[string]string, where string) (seedGrant, error) {
	a, ok := s.appRoles.Apps[strings.TrimSpace(g.App)]
	if !ok {
		return seedGrant{}, fmt.Errorf("%s: the app %q is not declared in APP_ROLES_FILE", where, g.App)
	}
	role := strings.TrimSpace(g.Role)
	if _, ok := a.Roles[role]; !ok {
		return seedGrant{}, fmt.Errorf("%s: the app %q declares no role %q", where, a.Name, g.Role)
	}
	if a.CardRole(role) {
		return seedGrant{}, fmt.Errorf("%s: %q is a card role, which only a card holds", where, role)
	}
	kind, ok := seedGrantKinds[strings.TrimSpace(g.Kind)]
	if !ok {
		return seedGrant{}, fmt.Errorf("%s: the kind %q is not person, list, domain, guests or network", where, g.Kind)
	}
	if kind != store.AssignPerson && strings.TrimSpace(g.Until) != "" {
		return seedGrant{}, fmt.Errorf("%s: only a person's role can have an end date", where)
	}
	as := store.RoleAssignment{App: a.Name, Role: role, Kind: kind, Ref: strings.TrimSpace(g.Ref)}
	switch kind {
	case store.AssignPerson:
		c, msg := s.personChange(a, role, g.Ref, g.Until)
		if msg != "" {
			return seedGrant{}, fmt.Errorf("%s: %s", where, msg)
		}
		as = c.A
	case store.AssignList, store.AssignDomainGroup:
		as.Ref = normalizeGroupName(as.Ref)
		want := store.GroupKindList
		if kind == store.AssignDomainGroup {
			want = store.GroupKindDomain
		}
		// A group the file does not name may already exist; the store
		// decides when the grant is made.
		if k := kinds[as.Ref]; k != "" && k != want {
			return seedGrant{}, fmt.Errorf("%s: %q is a %s group in the file", where, as.Ref, k)
		}
	case store.AssignNetwork:
		if _, ok := s.cfg.NetworkRanges[as.Ref]; !ok {
			return seedGrant{}, fmt.Errorf("%s: NETWORK_RANGES names no network %q", where, as.Ref)
		}
	case store.AssignGuests:
		if as.Ref != "" {
			return seedGrant{}, fmt.Errorf("%s: guests take no ref", where)
		}
	}
	if !roles.Honoured(as) {
		return seedGrant{}, fmt.Errorf("%s: a network or guests may hold only the User role", where)
	}
	return seedGrant{app: a, a: as, src: where}, nil
}

// seedRun makes a plan's changes and counts them.
type seedRun struct {
	s       *Server
	changes int
}

// record writes one admin-log record for a change the seed has made, and
// logs it.
func (r *seedRun) record(ctx context.Context, action, target, detail string) {
	r.changes++
	slog.Info("seed", "action", action, "target", target, "detail", detail)
	if err := r.s.store.RecordAdminEvent(ctx, store.AdminEvent{
		Actor: SeedActor, Action: action, Target: target, Detail: detail, CreatedAt: r.s.now(),
	}); err != nil {
		slog.Error("seed: record admin event", "action", action, "err", logErr(err))
	}
}

func (r *seedRun) groups(ctx context.Context) (map[string]store.Group, error) {
	gs, err := r.s.store.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]store.Group, len(gs))
	for _, g := range gs {
		out[g.Name] = g
	}
	return out, nil
}

// ensureGroup creates a group, or changes its label, as the file says.
func (r *seedRun) ensureGroup(ctx context.Context, have map[string]store.Group, name, label, kind string) error {
	g, ok := have[name]
	switch {
	case ok && g.Kind != kind:
		return fmt.Errorf("the group %q already exists as a %s group", name, g.Kind)
	case !ok:
		if err := r.s.store.CreateGroupOfKind(ctx, name, label, kind); err != nil {
			return fmt.Errorf("creating the group %q: %w", name, err)
		}
		r.record(ctx, store.AdminActionGroupCreate, name, kind)
	case label != "" && g.Label != label:
		if _, err := r.s.store.UpdateGroupLabel(ctx, name, label); err != nil {
			return fmt.Errorf("labelling the group %q: %w", name, err)
		}
		r.record(ctx, store.AdminActionGroupLabel, name, label)
	}
	return nil
}

func (r *seedRun) domainGroups(ctx context.Context, p *seedPlan) error {
	have, err := r.groups(ctx)
	if err != nil {
		return err
	}
	domains, err := r.s.store.ListGroupDomains(ctx)
	if err != nil {
		return err
	}
	for _, g := range p.domainGroups {
		if err := r.ensureGroup(ctx, have, g.Name, g.Label, store.GroupKindDomain); err != nil {
			return err
		}
		for _, d := range g.Domains {
			if slices.Contains(domains[g.Name], d) {
				continue
			}
			if err := r.s.store.AddGroupDomain(ctx, g.Name, d); err != nil {
				return fmt.Errorf("adding %s to %q: %w", d, g.Name, err)
			}
			r.record(ctx, store.AdminActionGroupDomainAdd, g.Name, d)
		}
	}
	return nil
}

func (r *seedRun) lists(ctx context.Context, p *seedPlan) error {
	have, err := r.groups(ctx)
	if err != nil {
		return err
	}
	for _, l := range p.lists {
		if err := r.ensureGroup(ctx, have, l.Name, l.Label, store.GroupKindList); err != nil {
			return err
		}
		if _, synced := r.s.feedFor(l.Name); synced && len(l.Members) > 0 {
			return fmt.Errorf("the list %q is filled from a feed (GROUP_FEEDS), so its members cannot be added by hand", l.Name)
		}
	}
	return nil
}

// members adds each list's missing members. An address the gateway does not
// count as staff is refused for a staff-only list, a list one includes, or
// any list while the gateway cannot tell (G34), as on the Groups page.
func (r *seedRun) members(ctx context.Context, p *seedPlan) error {
	added := false
	for _, l := range p.lists {
		current, err := r.s.store.ListGroupMembers(ctx, l.Name)
		if err != nil {
			return err
		}
		reason, _ := r.s.targetRefusal(ctx, l.Name)
		var add []string
		for _, e := range l.Members {
			if slices.Contains(current, e) {
				continue
			}
			if reason != "" && !r.s.known(ctx, e) {
				return fmt.Errorf("lists: %s is not staff, and the list %q is staff only, so the address cannot be added (G34)", e, l.Name)
			}
			add = append(add, e)
		}
		if len(add) == 0 {
			continue
		}
		done, err := r.s.store.AddGroupMembers(ctx, l.Name, add)
		if err != nil {
			return fmt.Errorf("adding members to %q: %w", l.Name, err)
		}
		for _, e := range done {
			added = true
			r.record(ctx, store.AdminActionGroupAddMember, l.Name, e)
		}
	}
	if added {
		r.s.markGroupsChanged(r.s.now())
	}
	return nil
}

// grants gives each grant that is missing or differs: those to lists when
// lists is set, and the rest otherwise. Each passes giveRefusal, the test
// every way of giving a role on the admin pages passes.
func (r *seedRun) grants(ctx context.Context, p *seedPlan, lists bool) error {
	world, err := r.s.loadRolesWorld(ctx)
	if err != nil {
		return err
	}
	current := map[string]store.RoleAssignment{}
	for _, as := range world.as {
		current[as.App+"|"+as.Role+"|"+as.Kind+"|"+as.Ref] = as
	}
	for _, g := range p.grants {
		if (g.a.Kind == store.AssignList) != lists {
			continue
		}
		if have, ok := current[g.a.App+"|"+g.a.Role+"|"+g.a.Kind+"|"+g.a.Ref]; ok && have.Until.Equal(g.a.Until) {
			continue
		}
		if msg := r.s.giveRefusal(ctx, world, g.app, g.a); msg != "" {
			if msg == msgGiveNoSuchHolder {
				msg = "there is no such holder"
			}
			return fmt.Errorf("%s: %s", g.src, msg)
		}
		a := g.a
		a.CreatedBy = SeedActor
		detail := a.Kind + " " + a.Ref
		if !a.Until.IsZero() {
			detail += " until " + r.s.longDate(a.Until.Add(-time.Second))
		}
		ev := store.AdminEvent{Actor: SeedActor, Action: store.AdminActionRoleGive, Target: a.App + ":" + a.Role,
			Detail: strings.TrimSpace(detail), CreatedAt: r.s.now()}
		if err := r.s.store.ApplyRoleChanges(ctx, []store.RoleAssignment{a}, nil, []store.AdminEvent{ev}); err != nil {
			return fmt.Errorf("%s: %w", g.src, err)
		}
		r.changes++
		slog.Info("seed", "action", ev.Action, "target", ev.Target, "detail", ev.Detail)
		r.s.forgetRoles()
		// The next grant's check sees this one (a list made staff only).
		if world, err = r.s.loadRolesWorld(ctx); err != nil {
			return err
		}
	}
	return nil
}

// totpSetter is the store's way to save an authenticator secret, which
// -totp-enroll uses.
type totpSetter interface {
	SetTOTPSecret(ctx context.Context, email, sealed string) error
}

// adminTOTP stores each administrator's secret, sealed with
// DATA_ENCRYPTION_KEY as -totp-enroll seals it, unless the same secret is
// stored already. The secret is never logged.
func (r *seedRun) adminTOTP(ctx context.Context, p *seedPlan) error {
	if len(p.totp) == 0 {
		return nil
	}
	set, ok := r.s.store.(totpSetter)
	if !ok {
		return errors.New("this store cannot save an authenticator secret")
	}
	for _, t := range p.totp {
		if have, ok, err := r.s.getTOTPSecret(ctx, t.Email); err == nil && ok && have == t.Secret {
			continue
		}
		sealed, err := r.s.secrets.Seal(t.Secret)
		if err != nil {
			return err
		}
		if err := set.SetTOTPSecret(ctx, t.Email, sealed); err != nil {
			return err
		}
		r.record(ctx, store.AdminActionTOTPEnrol, t.Email, "")
	}
	return nil
}
