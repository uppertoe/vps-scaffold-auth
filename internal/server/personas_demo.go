//go:build demo

// The personas API of a demonstration build: the Front desk creates a
// visit's team with its three personas, reads its state, and revokes
// it. It listens only on the private network the gateway shares with the
// Front desk (DEMO_PERSONAS_LISTEN), answers only that network
// (DEMO_PERSONAS_SUBNET) and a bearer token whose hash it holds, and has no
// route on the public listener.

package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/demo"
	"github.com/uppertoe/vps-scaffold-auth/internal/ratelimit"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// KindDemoTeam is the restore guard's record of a team's
// revocation: its one argument is the team's ID. A restore of a
// database from before the revocation retires the team again.
const KindDemoTeam = "demo-team"

// legacyKindDemoTeam is the kind a ledger written before the workspace was
// renamed the team holds. It is registered beside KindDemoTeam with the same
// replay. Remove it with the other items of the migration-cleanup in
// design-docs/proposals/admin-simplification.md.
const legacyKindDemoTeam = "demo-workspace"

func init() {
	replay := func(ctx context.Context, db restoreguard.DB, args []string) error {
		r, ok := db.(interface {
			RetireDemoTeam(context.Context, string, time.Time) ([]string, error)
			MarkDemoTeamRevoked(context.Context, string, time.Time) error
		})
		if !ok {
			return errors.New("the database cannot retire a demonstration team")
		}
		// A detected restore signs everyone out, so the team's
		// sessions are ended already; it is retired and marked here.
		if _, err := r.RetireDemoTeam(ctx, args[0], time.Now()); err != nil {
			return err
		}
		return r.MarkDemoTeamRevoked(ctx, args[0], time.Now())
	}
	restoreguard.RegisterReplay(KindDemoTeam, 1, replay)
	restoreguard.RegisterReplay(legacyKindDemoTeam, 1, replay)
}

// addressDraws is how many times a persona's address is drawn again after a
// collision before the team is refused.
const addressDraws = 8

// Personas is the personas API and the team sweeper.
type Personas struct {
	s      *Server
	st     *store.SQLite
	g      *restoreguard.Guard
	roles  demo.RoleMap
	tokens demo.TokenHashes
	subnet netip.Prefix
	// newAddress draws an address; a test may replace it to force a
	// collision.
	newAddress func(demo.Persona) string
	// creates limits the teams each token may make in an hour, and
	// handoffs the handoffs.
	creates  *ratelimit.Limiter
	handoffs *ratelimit.Limiter
}

// createsPerHour is how many teams one token may make in an hour, and
// handoffsPerHour how many handoffs; maxHandoffBody bounds a handoff's
// request.
const (
	createsPerHour  = 60
	handoffsPerHour = 600
	maxHandoffBody  = 1024
)

// NewPersonas makes the personas API over the raw store st, recording each
// revocation with g. The role map must give each persona only roles the
// app roles manifest declares, and never a card role.
func (s *Server) NewPersonas(st *store.SQLite, g *restoreguard.Guard) (*Personas, error) {
	f, err := os.Open(s.cfg.DemoPersonaRolesFile)
	if err != nil {
		return nil, fmt.Errorf("DEMO_PERSONA_ROLES_FILE: %w", err)
	}
	defer f.Close()
	rm, err := demo.ParseRoleMap(f)
	if err != nil {
		return nil, fmt.Errorf("DEMO_PERSONA_ROLES_FILE: %w", err)
	}
	for key, grants := range rm {
		for _, gr := range grants {
			if !s.appRoles.Has(gr.App, gr.Role) {
				return nil, fmt.Errorf("DEMO_PERSONA_ROLES_FILE: %s is given %s in %s, which APP_ROLES_FILE does not declare", key, gr.Role, gr.App)
			}
			if s.appRoles.CardRole(gr.App, gr.Role) {
				return nil, fmt.Errorf("DEMO_PERSONA_ROLES_FILE: %s is given %s in %s, which is a card role", key, gr.Role, gr.App)
			}
		}
	}
	p := &Personas{s: s, st: st, g: g, roles: rm, subnet: s.cfg.DemoPersonasSubnet, newAddress: demo.NewAddress,
		creates: ratelimit.New(createsPerHour, time.Hour), handoffs: ratelimit.New(handoffsPerHour, time.Hour)}
	for _, h := range s.cfg.DemoPersonasTokenHashes {
		sum, err := demo.ParseTokenHash(h)
		if err != nil {
			return nil, err
		}
		p.tokens = append(p.tokens, sum)
	}
	if len(p.tokens) == 0 || !p.subnet.IsValid() {
		return nil, errors.New("the personas API has no token or no network")
	}
	s.personas = p
	return p, nil
}

// teamJSON is the API's view of a team. It never holds a code.
type teamJSON struct {
	ID       string        `json:"workspace"`
	State    string        `json:"state"`
	Expires  string        `json:"expires"`
	Personas []personaJSON `json:"personas"`
}

type personaJSON struct {
	UID     string `json:"uid"`
	Key     string `json:"persona"`
	Name    string `json:"name"`
	Address string `json:"address"`
}

func viewOf(w store.DemoTeam) teamJSON {
	v := teamJSON{ID: w.ID, State: "live", Expires: w.Expires.UTC().Format(time.RFC3339), Personas: []personaJSON{}}
	if !w.Revoked.IsZero() {
		v.State = "revoked"
	}
	for _, p := range w.Personas {
		v.Personas = append(v.Personas, personaJSON{UID: p.UID, Key: p.Key, Name: p.Name, Address: p.Address})
	}
	return v
}

// Handler serves the personas API. It is mounted on its own listener by
// main, never on the one Caddy proxies.
func (p *Personas) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/demo/workspaces", p.handleCreate)
	mux.HandleFunc("GET /v1/demo/workspaces/{id}", p.handleGet)
	mux.HandleFunc("POST /v1/demo/workspaces/{id}/revoke", p.handleRevoke)
	mux.HandleFunc("POST /v1/demo/workspaces/{id}/handoffs", p.handleHandoff)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { apiError(w, http.StatusNotFound, "not found") })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path.Clean(r.URL.Path) {
			apiError(w, http.StatusNotFound, "not found")
			return
		}
		if reason := p.refuse(r, r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/handoffs")); reason != "" {
			slog.Warn("personas: refused a request", "reason", reason, "client", r.RemoteAddr)
			apiError(w, http.StatusUnauthorized, "refused")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// refuse says why a request is refused before any route sees it, or "" to
// let it through: a source outside the network, a query, a cookie, a body,
// or a missing or wrong bearer token. The token is read from the
// Authorization header alone and is never logged.
func (p *Personas) refuse(r *http.Request, jsonBody bool) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !p.subnet.Contains(ap.Addr().Unmap()) {
		return "source outside the network"
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return "a query"
	}
	if len(r.Header.Values("Cookie")) > 0 {
		return "a cookie"
	}
	switch {
	case jsonBody:
		// A handoff's request is a small JSON body, never a token.
		if r.ContentLength < 1 || r.ContentLength > maxHandoffBody || r.Header.Get("Content-Type") != "application/json" {
			return "a body that is not a handoff request"
		}
	case r.ContentLength != 0 || len(r.TransferEncoding) > 0:
		return "a body"
	}
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 {
		return "no bearer token"
	}
	tok, ok := strings.CutPrefix(auth[0], "Bearer ")
	if !ok || !p.tokens.Accepts(tok) {
		return "a wrong bearer token"
	}
	return ""
}

func apiError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func apiJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// errUnknownTeam is the answer for an ID that names no team,
// whatever its form, so that a guessed ID learns nothing.
var errUnknownTeam = errors.New("no such team")

func (p *Personas) handleCreate(w http.ResponseWriter, r *http.Request) {
	// The limit is kept per token, by the token's hash, so a rotation's two
	// tokens have one limit each.
	if !p.creates.Allow(tokenKey(r)) {
		apiError(w, http.StatusTooManyRequests, "too many teams made in the last hour")
		return
	}
	team, err := p.Create(r.Context())
	switch {
	case errors.Is(err, store.ErrTeamsFull):
		apiError(w, http.StatusServiceUnavailable, "the demonstration is full")
	case err != nil:
		slog.Error("personas: a team could not be made", "err", logErr(err))
		apiError(w, http.StatusInternalServerError, "the team could not be made")
	default:
		apiJSON(w, http.StatusCreated, viewOf(team))
	}
}

func (p *Personas) handleGet(w http.ResponseWriter, r *http.Request) {
	team, err := p.team(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, errUnknownTeam):
		apiError(w, http.StatusNotFound, "not found")
	case err != nil:
		apiError(w, http.StatusInternalServerError, "the team could not be read")
	default:
		apiJSON(w, http.StatusOK, viewOf(team))
	}
}

func (p *Personas) handleRevoke(w http.ResponseWriter, r *http.Request) {
	err := p.Revoke(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, errUnknownTeam):
		apiError(w, http.StatusNotFound, "not found")
	case err != nil:
		slog.Error("personas: a team could not be revoked", "err", logErr(err))
		apiError(w, http.StatusInternalServerError, "the team could not be revoked")
	default:
		apiJSON(w, http.StatusOK, map[string]string{"workspace": r.PathValue("id"), "state": "revoked"})
	}
}

// team reads a team by an ID of the right form.
func (p *Personas) team(ctx context.Context, id string) (store.DemoTeam, error) {
	if !demo.ValidTeamID(id) {
		return store.DemoTeam{}, errUnknownTeam
	}
	team, ok, err := p.st.DemoTeamByID(ctx, id)
	if err != nil {
		return team, err
	}
	if !ok {
		return team, errUnknownTeam
	}
	return team, nil
}

// Create makes a team with its three personas and their roles, all or
// none. A collision of an address with any address ever issued draws the
// addresses again, at most addressDraws times; then nothing is made.
func (p *Personas) Create(ctx context.Context) (store.DemoTeam, error) {
	now := p.s.now()
	for range addressDraws {
		team := store.DemoTeam{ID: demo.NewTeamID(), Created: now, Expires: now.Add(p.s.cfg.DemoTeamMaxAge)}
		var grants []store.RoleAssignment
		bad := false
		for _, per := range demo.Personas {
			addr := p.newAddress(per)
			if !demo.ValidAddress(addr) {
				bad = true
				break
			}
			team.Personas = append(team.Personas, store.DemoPersona{UID: demo.NewPersonaID(), Key: per.Key, Name: per.Name, Address: addr})
			for _, gr := range p.roles[per.Key] {
				grants = append(grants, store.RoleAssignment{App: gr.App, Role: gr.Role, Kind: store.AssignPerson, Ref: addr, Until: team.Expires, How: store.AssignedByAdmin})
			}
		}
		if bad {
			continue
		}
		err := p.st.CreateDemoTeam(ctx, team, grants, p.s.cfg.DemoMaxTeams)
		if errors.Is(err, store.ErrAddressTaken) {
			continue
		}
		if err != nil {
			return store.DemoTeam{}, err
		}
		p.s.forgetRoles()
		slog.Info("personas: a team was made", "team", team.ID)
		return team, nil
	}
	return store.DemoTeam{}, errors.New("no unused address could be drawn")
}

// Revoke revokes a team, idempotently, under the lock a sign-in takes
// to start a session, in this order:
//
//  1. Recorded by the restore guard, the personas are retired in one
//     transaction: their codes, wrong-code counts, role assignments and
//     rows are deleted and a tombstone is kept for each address. From then
//     on no sign-in can start a session for them (personaSignInAllowed).
//  2. A cutoff is written for each address, and their sessions and every
//     session of the team are ended.
//  3. The team is marked revoked.
//
// If step 2 or 3 fails, the team is not marked revoked, so the next
// call (the sweeper's, within a minute) ends the team's sessions again
// by their team; the personas are already retired and cannot sign in
// meanwhile. A team already marked revoked is answered as revoked.
func (p *Personas) Revoke(ctx context.Context, id string) error {
	team, err := p.team(ctx, id)
	if err != nil {
		return err
	}
	if !team.Revoked.IsZero() {
		return nil
	}
	addrs := make([]string, 0, len(team.Personas))
	set := map[string]bool{}
	for _, per := range team.Personas {
		addrs = append(addrs, per.Address)
		set[per.Address] = true
	}
	l := p.s.live
	l.write.Lock()
	defer l.write.Unlock()
	defer p.s.forgetRoles()
	err = p.g.Revoke(ctx, func() ([]restoreguard.Removal, error) {
		return []restoreguard.Removal{{Kind: KindDemoTeam, Args: []string{id}}}, nil
	}, func() error {
		_, err := p.st.RetireDemoTeam(ctx, id, p.s.now())
		return err
	})
	if err != nil {
		return err
	}
	if err := p.s.revokeLocked(ctx, addrs, func(x *store.Session) bool { return set[x.Email] || x.Team == id }, p.s.now(), nil); err != nil {
		return err
	}
	if err := p.st.MarkDemoTeamRevoked(ctx, id, p.s.now()); err != nil {
		return err
	}
	slog.Info("personas: a team was revoked", "team", id, "personas", len(addrs))
	return nil
}

// Sweep revokes every team past its expiry. A team that cannot be
// revoked is left for the next sweep, never dropped; the number left is
// returned with the first error.
func (p *Personas) Sweep(ctx context.Context) (int, error) {
	// Tombstones older than tombstoneAge are pruned
	// (store.PruneDemoTombstones). A failed prune is logged and the
	// expired teams are revoked all the same.
	if err := p.st.PruneDemoTombstones(ctx, p.s.now().Add(-tombstoneAge)); err != nil {
		slog.Error("personas: old tombstones could not be pruned; the sweep goes on", "err", logErr(err))
	}
	if err := p.st.PruneDemoHandoffs(ctx, p.s.now(), p.s.now().Add(-p.s.cfg.OTPTTL)); err != nil {
		slog.Error("personas: expired handoffs could not be pruned; the sweep goes on", "err", logErr(err))
	}
	ids, err := p.st.ExpiredDemoTeams(ctx, p.s.now())
	if err != nil {
		return 0, err
	}
	var first error
	left := 0
	for _, id := range ids {
		if err := p.Revoke(ctx, id); err != nil {
			left++
			if first == nil {
				first = err
			}
		}
	}
	return left, first
}

// tombstoneAge is how long a retired address's tombstone is kept: a year.
// Each visit retires three addresses, so tombstones kept for ever would
// grow without bound. An address retired more than a year ago may in
// principle be drawn again; each name's random part has 2^50 values, so
// that is unlikely, and every draw is still checked against the tombstones
// kept and every live persona.
const tombstoneAge = 365 * 24 * time.Hour

// teamSweepEvery is how often the sweeper looks for expired teams.
const teamSweepEvery = time.Minute

// StartSweeper sweeps at once and then every teamSweepEvery until ctx ends.
func (p *Personas) StartSweeper(ctx context.Context) {
	go func() {
		t := time.NewTicker(teamSweepEvery)
		defer t.Stop()
		for {
			if left, err := p.Sweep(ctx); err != nil {
				slog.Error("personas: expired teams are left for the next sweep", "left", left, "err", logErr(err))
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// personaSignInAllowed refuses, under the lock a sign-in takes to start a
// session, a session for an address in the personas' domain that is not a
// live persona's: one retired while its sign-in was under way, or one never
// issued. Every other address is left to the usual checks.
func (s *Server) personaSignInAllowed(ctx context.Context, email string) error {
	if !strings.HasSuffix(email, "@"+demo.AddressDomain) {
		return nil
	}
	if s.personas == nil {
		return errGrantGone
	}
	_, _, ok, err := s.personas.st.DemoPersonaByAddress(ctx, email)
	if err != nil {
		return err
	}
	if !ok {
		return errGrantGone
	}
	return nil
}

// tokenKey is the limiter's key for the request's token: its SHA-256, never
// the token itself.
func tokenKey(r *http.Request) string {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// handleHandoff gives the Front desk a single-use handoff for one live
// persona of a live team, and one destination on the demonstration's
// domain. The token is returned once and stored only as its SHA-256.
func (p *Personas) handleHandoff(w http.ResponseWriter, r *http.Request) {
	if !p.handoffs.Allow(tokenKey(r)) {
		apiError(w, http.StatusTooManyRequests, "too many handoffs in the last hour")
		return
	}
	id := r.PathValue("id")
	if !demo.ValidTeamID(id) {
		apiError(w, http.StatusNotFound, "not found")
		return
	}
	var req struct {
		UID string `json:"uid"`
		RD  string `json:"rd"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxHandoffBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || !demo.ValidPersonaID(req.UID) {
		apiError(w, http.StatusBadRequest, "a handoff needs a persona's uid and a destination")
		return
	}
	rd := authz.SafeRedirect(req.RD, p.s.cfg.Domain, "")
	ru, err := url.Parse(rd)
	if rd == "" || err != nil || ru.Scheme != "https" || !demo.Under(ru.Hostname(), p.s.cfg.DemoDomain) {
		apiError(w, http.StatusBadRequest, "the destination must be an https address on the demonstration's domain")
		return
	}
	var raw [32]byte
	rand.Read(raw[:])
	tok := base64.RawURLEncoding.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(tok))
	now := p.s.now()
	exp := now.Add(demoHandoffTTL)
	ok, err := p.st.CreateDemoHandoff(r.Context(), sum[:], store.DemoHandoff{Team: id, UID: req.UID, Redirect: rd, Expires: exp}, demoMaxHandoffs, now)
	switch {
	case errors.Is(err, store.ErrHandoffsFull):
		apiError(w, http.StatusTooManyRequests, "the team holds as many unused handoffs as it may")
	case err != nil:
		slog.Error("personas: a handoff could not be made", "err", logErr(err))
		apiError(w, http.StatusInternalServerError, "the handoff could not be made")
	case !ok:
		apiError(w, http.StatusNotFound, "not found")
	default:
		apiJSON(w, http.StatusCreated, map[string]string{"handoff": tok, "expires": exp.UTC().Format(time.RFC3339)})
	}
}
