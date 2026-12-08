package server

// A reference model of authentication strength, run against the real
// functions that decide it: tierRole, adminStepFresh, tierStale and
// adminTierHeld. The model is a small state machine over a session's kind,
// whether its address is listed in ADMIN_EMAILS, its second factor (none, an
// authenticator code or a passkey), the time of its last step-up and the
// time now. Events are generated from rand.PCG(seed, index), so a seed and
// an index reproduce a sequence exactly (the same scheme as the policy
// package's refmodel_*). A disagreement fails with the event sequence that
// caused it.
//
// The model is written from the documented rules, not from the code:
//
//   - With the authenticator off there is no second step, so every
//     administrator's session holds the tier.
//   - With it on, only a normal session that has passed the second step holds
//     the tier, for adminStepMaxAge from that step, inclusive. A step later
//     than now, or one recorded as the first instant of the epoch, counts for
//     nothing. A session from before the step time was recorded counts from
//     its sign-in.
//   - An administrator without the tier is built as an ordinary user, and a
//     member is built as a guest.
//   - A session is stale when its groups disagree with what the next renewal
//     would build; a member whose address is known is stale; guests and
//     break-glass sessions are never stale for their tier.

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

const (
	asNone    = "none"
	asTOTP    = "totp"
	asPasskey = "passkey"

	asAddr = "admin@example.com"
)

// ---- events -------------------------------------------------------------

// asEvent is one step of a sequence. Op is one of: signin (an emailed code,
// of session kind Kind), signin-passkey (an admin passkey; a person not
// listed has no admin passkey, so it signs them in without the second step),
// step-totp (the admin door), legacy (a normal session from before the step
// time was recorded; D is its sign-in age, -1 for no sign-in time at all),
// tick, back (the clock moves by D), delist, relist, renew.
type asEvent struct {
	Op   string
	Kind string
	D    time.Duration
}

func (e asEvent) String() string {
	switch e.Op {
	case "signin":
		return fmt.Sprintf("signin(kind=%q)", e.Kind)
	case "tick", "back", "legacy":
		return fmt.Sprintf("%s(%v)", e.Op, e.D)
	}
	return e.Op
}

func asString(evs []asEvent) string {
	parts := make([]string, len(evs))
	for i, e := range evs {
		parts[i] = fmt.Sprintf("%d:%s", i, e)
	}
	return strings.Join(parts, " -> ")
}

var (
	asKinds = []string{"", "", "", "", session.KindGuest, session.KindMember, session.KindBreakGlass}
	// Durations that straddle the freshness boundary on both sides.
	asTicks = []time.Duration{0, time.Second, 20 * time.Second, 31 * time.Second, 30 * time.Minute,
		adminStepMaxAge - time.Second, adminStepMaxAge, adminStepMaxAge + time.Second, 24 * time.Hour}
	asBacks = []time.Duration{time.Second, time.Hour, adminStepMaxAge + time.Hour}
)

// asGen builds sequence i of seed. The first event is always a sign-in.
func asGen(seed uint64, i int, ops []string) []asEvent {
	r := rand.New(rand.NewPCG(seed, uint64(i)))
	n := 3 + r.IntN(12)
	evs := []asEvent{{Op: "signin", Kind: asKinds[r.IntN(len(asKinds))]}}
	for len(evs) < n {
		e := asEvent{Op: ops[r.IntN(len(ops))]}
		switch e.Op {
		case "signin":
			e.Kind = asKinds[r.IntN(len(asKinds))]
		case "tick":
			e.D = asTicks[r.IntN(len(asTicks))]
		case "back":
			e.D = asBacks[r.IntN(len(asBacks))]
		case "legacy":
			e.D = []time.Duration{-1, 0, time.Hour, adminStepMaxAge, adminStepMaxAge + time.Second}[r.IntN(5)]
		}
		evs = append(evs, e)
	}
	return evs
}

// ---- the model ----------------------------------------------------------

// asModel is the state. Times are Unix seconds. stepAt is zero while no step
// time has been recorded; signedAt is zero for a session with no sign-in time.
type asModel struct {
	enabled bool // the authenticator is on (TOTP_ENABLED)
	listed  bool // the address is in ADMIN_EMAILS
	kind    string
	factor  string
	stepAt  int64
	signed  int64
	admin   bool // the session's groups carry admin
	now     int64
}

// role is the role the address is built from while the session renews.
func (m *asModel) role() string {
	if m.listed {
		return authz.RoleAdmin
	}
	return authz.RoleUser
}

// fresh is the admin second step being recent enough.
func (m *asModel) fresh() bool {
	if !m.enabled {
		return true
	}
	if m.kind != "" || m.factor == asNone {
		return false
	}
	at := m.stepAt
	if at == 0 {
		at = m.signed
	}
	if at <= 1 || at > m.now {
		return false
	}
	return m.now-at <= int64(adminStepMaxAge/time.Second)
}

func (m *asModel) tierRole(role string) string {
	switch {
	case role == authz.RoleAdmin && !m.fresh():
		return authz.RoleUser
	case role == authz.RoleMember:
		return authz.RoleGuest
	}
	return role
}

func (m *asModel) stale() bool {
	switch m.kind {
	case "":
		return m.admin != (m.tierRole(m.role()) == authz.RoleAdmin)
	case session.KindMember:
		return true // the address is known (staff at example.com)
	}
	return false
}

func (m *asModel) held() bool { return m.kind == "" && m.admin && m.fresh() }

// groupsNow is whether the session's groups carry admin when built now.
func (m *asModel) groupsNow() bool {
	return m.kind == "" && m.tierRole(m.role()) == authz.RoleAdmin
}

// signIn starts a session at now.
func (m *asModel) signIn(kind, factor string) {
	m.kind, m.factor, m.signed = kind, factor, m.now
	m.stepAt = 0
	if factor != asNone {
		m.stepAt = m.now
	}
	m.admin = m.groupsNow()
}

// apply moves the model through one event and says whether the event took
// effect (a step-up or admin passkey needs the authenticator on and a listed
// address; a renewal belongs to a normal session).
func (m *asModel) apply(e asEvent) {
	switch e.Op {
	case "signin":
		m.signIn(e.Kind, asNone)
	case "signin-passkey":
		if m.enabled && m.listed {
			m.signIn("", asPasskey)
		} else {
			m.signIn("", asNone)
		}
	case "step-totp":
		// The admin door takes a normal session of a listed address.
		if m.enabled && m.listed && m.kind == "" {
			m.factor, m.stepAt = asTOTP, m.now
			m.admin = m.groupsNow()
		}
	case "legacy":
		m.kind, m.factor, m.stepAt = "", asTOTP, 0
		m.signed = m.now - int64(e.D/time.Second)
		if e.D < 0 {
			m.signed = 0
		}
		m.admin = m.groupsNow()
	case "tick":
		m.now += int64(e.D / time.Second)
	case "back":
		m.now -= int64(e.D / time.Second)
	case "delist":
		m.listed = false
	case "relist":
		m.listed = true
	case "renew":
		if m.kind == "" {
			m.admin = m.groupsNow()
		}
	}
}

// ---- the differential ---------------------------------------------------

func asParams(t testing.TB) ([]uint64, int) {
	seeds, n := []uint64{1, 2, 3, 4}, 3000
	if s := os.Getenv("AUTHSTRENGTH_SEEDS"); s != "" {
		seeds = nil
		for _, f := range strings.Split(s, ",") {
			v, err := strconv.ParseUint(strings.TrimSpace(f), 10, 64)
			if err != nil {
				t.Fatalf("AUTHSTRENGTH_SEEDS: %v", err)
			}
			seeds = append(seeds, v)
		}
	}
	if s := os.Getenv("AUTHSTRENGTH_CASES"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil {
			t.Fatalf("AUTHSTRENGTH_CASES: %v", err)
		}
		n = v
	}
	return seeds, n
}

var asUnitOps = []string{"signin", "signin-passkey", "step-totp", "legacy", "tick", "tick", "tick", "back", "delist", "relist", "renew"}

// asReal is the real side: the server on a fake clock, and the identity as
// the gateway would hold it, tracked by the real functions.
type asReal struct {
	srv *Server
	id  session.Identity
}

func (r *asReal) build(m *asModel, role string) string {
	return r.srv.computeGroups(context.Background(), asAddr, r.srv.tierRole(&r.id, role))
}

func (r *asReal) role(m *asModel) string {
	if m.listed {
		return authz.RoleAdmin
	}
	return authz.RoleUser
}

// apply mirrors an event on the real side, the way the gateway changes the
// session: completeLogin, the admin door, the sliding renewal.
func (r *asReal) apply(m *asModel, e asEvent) {
	// m has already moved: its listed, enabled and now fields are the new truth.
	r.srv.now = func() time.Time { return time.Unix(m.now, 0) }
	r.srv.cfg.TOTPEnabled = m.enabled
	if m.listed {
		r.srv.policy = authz.NewPolicy([]string{asAddr})
	} else {
		r.srv.policy = authz.NewPolicy(nil)
	}
	signIn := func(kind string, factor bool) {
		r.id = session.Identity{Email: asAddr, Kind: kind, Auth: m.now}
		if factor {
			r.id.TOTP, r.id.Step = true, m.now
		}
		r.id.Groups = ""
		if kind == "" {
			r.id.Groups = r.build(m, r.role(m))
		}
	}
	switch e.Op {
	case "signin":
		signIn(e.Kind, false)
	case "signin-passkey":
		signIn("", m.enabled && m.listed)
	case "step-totp":
		if m.enabled && m.listed && r.id.Kind == "" {
			r.id.TOTP, r.id.Step = true, m.now
			r.id.Groups = r.build(m, r.role(m))
		}
	case "legacy":
		r.id = session.Identity{Email: asAddr, TOTP: true, Auth: m.signed}
		r.id.Groups = r.build(m, r.role(m))
	case "renew":
		if r.id.Kind == "" {
			r.id.Groups = r.build(m, r.role(m))
		}
	}
}

func (r *asReal) compare(m *asModel) []string {
	var bad []string
	chk := func(name string, got, want any) {
		if got != want {
			bad = append(bad, fmt.Sprintf("%s = %v, model says %v", name, got, want))
		}
	}
	id := &r.id
	chk("adminStepFresh", r.srv.adminStepFresh(id), m.fresh())
	chk("tierStale", r.srv.tierStale(id), m.stale())
	chk("adminTierHeld", r.srv.adminTierHeld(id), m.held())
	chk("session groups carry admin", authz.HasGroup(id.Groups, authz.RoleAdmin), m.admin)
	for _, role := range []string{authz.RoleAdmin, authz.RoleUser, authz.RoleGuest, authz.RoleMember, authz.RoleDeny} {
		chk("tierRole("+role+")", r.srv.tierRole(id, role), m.tierRole(role))
	}
	chk("adminStepFresh(nil)", r.srv.adminStepFresh(nil), !m.enabled)
	return bad
}

func TestAuthStrengthModelDifferential(t *testing.T) {
	srv, _ := testServer(t)
	seeds, n := asParams(t)
	total := 0
	reached := map[string]int{}
	for _, seed := range seeds {
		for i := 0; i < n; i++ {
			evs := asGen(seed, i, asUnitOps)
			r := rand.New(rand.NewPCG(seed, uint64(i)+1<<40))
			m := &asModel{enabled: r.IntN(5) != 0, listed: r.IntN(4) != 0, now: 1_800_000_000}
			real := &asReal{srv: srv}
			for k, e := range evs {
				m.apply(e)
				real.apply(m, e)
				bad := real.compare(m)
				if m.held() {
					reached["tier held"]++
				}
				if m.stale() {
					reached["stale"]++
				}
				if m.kind == "" && m.listed && m.enabled && m.factor != asNone && !m.fresh() {
					reached["lapsed step"]++
				}
				if len(bad) > 0 {
					t.Fatalf("seed %d case %d disagrees after event %d (enabled=%v):\n  %s\n  sequence: %s\n  state: %+v",
						seed, i, k, m.enabled, strings.Join(bad, "\n  "), asString(evs[:k+1]), *m)
				}
			}
			total++
		}
	}
	t.Logf("%d sequences; states reached: %v", total, reached)
	for _, c := range []string{"tier held", "stale", "lapsed step"} {
		if reached[c] < 50 {
			t.Errorf("the corpus reached %q only %d times", c, reached[c])
		}
	}
}

// The boundary itself, spelled out: the tier lasts adminStepMaxAge from the
// step, inclusive, and a step in the future or at the epoch's first instant
// counts for nothing.
func TestAuthStrengthBoundary(t *testing.T) {
	srv, _ := testServer(t)
	srv.cfg.TOTPEnabled = true
	const step = int64(1_800_000_000)
	max := int64(adminStepMaxAge / time.Second)
	for _, c := range []struct {
		now  int64
		want bool
	}{{step - 1, false}, {step, true}, {step + max, true}, {step + max + 1, false}} {
		srv.now = func() time.Time { return time.Unix(c.now, 0) }
		m := &asModel{enabled: true, kind: "", factor: asTOTP, stepAt: step, now: c.now}
		got := srv.adminStepFresh(&session.Identity{TOTP: true, Step: step})
		if got != c.want || m.fresh() != c.want {
			t.Errorf("now = step%+d: code %v, model %v, want %v", c.now-step, got, m.fresh(), c.want)
		}
	}
}
