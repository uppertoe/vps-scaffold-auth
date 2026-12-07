package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/ratelimit"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The members endpoint lets an app ask who is in a group, for work it does
// outside a request (a weekly digest to the coordinators, say), so that group
// membership is kept in the gateway and nowhere else.
//
// It is served on its own listener (config.DefaultMembersListenAddr), which Caddy never
// proxies, so only containers on the server's Docker network can reach it.
// Each app has its own bearer token and may read only the groups listed for
// it in MEMBER_READERS_FILE, each once an administrator has approved it. The answer is the members the gateway applies now,
// through includes, less any address that is not staff: a guest
// member is told about the group when signed in, but is never reported here
// (the owner's choice, 2026-11-03).

// memberReader is a configured app, with its tokens hashed for comparison:
// its current token and, during a rotation, its next token.
type memberReader struct {
	app      string
	hash     [32]byte
	nextHash [32]byte
	hasNext  bool
	// groups each need an administrator's approval (see
	// member_reader_approvals.go).
	groups []string
}

type membersAPI struct {
	readers []memberReader
	// perApp bounds how often one app may read; perIP bounds requests that
	// arrive without a valid token.
	perApp, perIP *ratelimit.Limiter
	// tokenLogged is when each app with a next token last had a line
	// logged for each of its tokens (noteToken).
	tokenMu     sync.Mutex
	tokenLogged map[tokenUse]time.Time
}

func newMembersAPI(readers []config.MemberReader) *membersAPI {
	api := &membersAPI{
		perApp:      ratelimit.New(120, time.Minute, ratelimit.WithName("members_per_app")),
		perIP:       ratelimit.New(30, time.Minute, ratelimit.WithName("members_per_ip")),
		tokenLogged: map[tokenUse]time.Time{},
	}
	for _, r := range readers {
		mr := memberReader{app: r.App, hash: sha256.Sum256([]byte(r.Token)), groups: r.Groups}
		if r.NextToken != "" {
			mr.nextHash, mr.hasNext = sha256.Sum256([]byte(r.NextToken)), true
		}
		api.readers = append(api.readers, mr)
	}
	return api
}

// reader returns the app a bearer token belongs to, and whether it is the
// app's next token. Every configured token, current and next, is compared,
// in constant time, whatever matches first.
func (a *membersAPI) reader(token string) (found memberReader, next, ok bool) {
	h := sha256.Sum256([]byte(token))
	for _, r := range a.readers {
		if subtle.ConstantTimeCompare(h[:], r.hash[:]) == 1 {
			found, next, ok = r, false, true
		}
		// An app without a next token has a zero nextHash, which no
		// token's SHA-256 is.
		if subtle.ConstantTimeCompare(h[:], r.nextHash[:]) == 1 {
			found, next, ok = r, true, true
		}
	}
	return found, next, ok
}

// tokenUse is an app and which of its tokens it read with.
type tokenUse struct {
	app  string
	next bool
}

// tokenLogEvery is how often, at most, noteToken logs one app's use of one
// of its tokens.
const tokenLogEvery = time.Minute

// noteToken logs, for an app that has a next token, which of its tokens it
// read with, at most once a minute for each token, so that two replicas
// part-way through a rotation cannot log at every read. The last line for
// the current token is therefore within a minute of its last use, and once
// no more such lines appear the operator can remove it. It names the
// setting, never the token.
func (a *membersAPI) noteToken(r memberReader, next bool, now time.Time) {
	if !r.hasNext {
		return
	}
	use := tokenUse{r.app, next}
	a.tokenMu.Lock()
	last, seen := a.tokenLogged[use]
	due := !seen || now.Sub(last) >= tokenLogEvery
	if due {
		a.tokenLogged[use] = now
	}
	a.tokenMu.Unlock()
	if !due {
		return
	}
	env, which := config.MemberReaderTokenEnv(r.app), "current"
	if next {
		env, which = config.MemberReaderNextTokenEnv(r.app), "next"
	}
	slog.Info(fmt.Sprintf("members: %s read with its %s token, %s", r.app, which, env))
}

// MembersHandler serves the members endpoint. It is mounted on its own
// listener by main, never on the one Caddy proxies.
func (s *Server) MembersHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/groups/{group}/members", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			membersError(w, http.StatusMethodNotAllowed, "only GET is served")
			return
		}
		s.handleGroupMembers(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		membersError(w, http.StatusNotFound, "not found")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only a container on the server's own network may ask. A port
		// published by mistake (compose "ports:") keeps the caller's public
		// address through Docker's NAT, so this refuses it; the token is the
		// boundary between containers on the network.
		if !privateSource(r.RemoteAddr) {
			slog.Warn("members: refused a request from outside the private network", "client", r.RemoteAddr)
			membersError(w, http.StatusForbidden, "this endpoint answers only the server's own network")
			return
		}
		// A request carrying forwarding headers went through a proxy, which
		// no app on the network needs; refuse it as a second sign of a
		// wiring mistake.
		for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "X-Real-Ip"} {
			if r.Header.Get(h) != "" {
				slog.Warn("members: refused a proxied request", "header", h, "client", r.RemoteAddr)
				membersError(w, http.StatusForbidden, "this endpoint is not served through a proxy")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) handleGroupMembers(w http.ResponseWriter, r *http.Request) {
	api := s.members
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	token, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	reader, next, ok := api.reader(strings.TrimSpace(token))
	if !hasBearer || !ok {
		if !api.perIP.Allow(limitKey(ip)) {
			membersError(w, http.StatusTooManyRequests, "too many requests")
			return
		}
		slog.Warn("members: refused a request with no valid token", "client", logValue(ip))
		w.Header().Set("WWW-Authenticate", `Bearer realm="members"`)
		membersError(w, http.StatusUnauthorized, "a valid bearer token is required")
		return
	}
	if !api.perApp.Allow(reader.app) {
		membersError(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	api.noteToken(reader, next, s.now())
	group := normalizeGroupName(r.PathValue("group"))
	// A group the app may not read and a group that does not exist get the
	// same answer, so an app cannot learn which groups exist.
	const notPermitted = "this app may not read that group, or the group does not exist"
	// An app that uses workspaces keeps each workspace's people apart, and
	// a group is not scoped to a workspace, so such an app reads no group.
	// It gets the same answer as for a group it may not read.
	if s.appRoles.Tenant(reader.app) {
		slog.Warn("members: an app that uses workspaces asked for a group, which it may not read", "app", reader.app)
		membersError(w, http.StatusForbidden, notPermitted)
		return
	}
	if !slices.Contains(reader.groups, group) {
		slog.Warn("members: an app asked for a group it may not read", "app", reader.app, "group", logValue(group))
		membersError(w, http.StatusForbidden, notPermitted)
		return
	}
	// A pair is served only once an administrator has approved it, checked
	// at every read so that an approval or withdrawal takes effect at once.
	// An unapproved read gets the same answer as a group the app may not
	// read, and is not recorded.
	approved, err := s.store.MemberReaderApproved(r.Context(), reader.app, group)
	if err != nil {
		slog.Error("members: reading", "app", reader.app, "group", logValue(group), "err", logErr(err))
		membersError(w, http.StatusInternalServerError, "the members could not be read")
		return
	}
	if !approved {
		slog.Warn("members: an app asked for a group an administrator has not approved", "app", reader.app, "group", logValue(group))
		membersError(w, http.StatusForbidden, notPermitted)
		return
	}
	// A domain group admits everyone at its domains and keeps no member
	// list, so an empty answer would be wrong. The kind is checked at every
	// read, because a group can be replaced by one of the other kind.
	kind, exists, err := s.store.GroupKind(r.Context(), group)
	if err != nil {
		slog.Error("members: reading", "app", reader.app, "group", logValue(group), "err", logErr(err))
		membersError(w, http.StatusInternalServerError, "the members could not be read")
		return
	}
	if !exists {
		membersError(w, http.StatusForbidden, notPermitted)
		return
	}
	if kind == store.GroupKindDomain {
		slog.Error("members: an app asked for a domain group, which has no member list", "app", reader.app, "group", logValue(group))
		membersError(w, http.StatusConflict, "domain group has no member list")
		return
	}
	all, exists, err := s.store.GroupMembersResolved(r.Context(), group)
	if err != nil {
		slog.Error("members: reading", "app", reader.app, "group", logValue(group), "err", logErr(err))
		membersError(w, http.StatusInternalServerError, "the members could not be read")
		return
	}
	if !exists {
		membersError(w, http.StatusForbidden, notPermitted)
		return
	}
	// Only known people (knownRole: ADMIN_EMAILS, or a domain group's
	// domains): they are the ones the gateway signs in as staff. A
	// membership kept for an address that is no longer known is not
	// reported.
	// While the gateway cannot tell who is staff, it says so rather than
	// answer with an empty list, which an app would take as everyone gone.
	if s.rolesUnavailable(r.Context()) {
		membersError(w, http.StatusServiceUnavailable, "the members cannot be read just now")
		return
	}
	members := make([]string, 0, len(all))
	for _, e := range all {
		if s.known(r.Context(), e) {
			members = append(members, e)
		}
	}
	now := s.now()
	if err := s.store.RecordMemberRead(r.Context(), reader.app, group, ip, now); err != nil {
		// The audit is part of the contract: no record, no answer.
		slog.Error("members: recording a read", "app", reader.app, "group", logValue(group), "err", logErr(err))
		membersError(w, http.StatusInternalServerError, "the members could not be read")
		return
	}
	writeMembersJSON(w, http.StatusOK, map[string]any{
		"group":   group,
		"members": members,
		"as_of":   now.UTC().Format(time.RFC3339),
	})
}

// privateSource reports whether a remote address is loopback or private
// (RFC 1918, or an IPv6 unique local address), as every Docker network is.
func privateSource(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate())
}

// domainGroupReads returns, for each configured reader, the groups it is
// listed for that are domain groups, which it cannot read. A group that
// cannot be looked up is left out. Group kinds live in the store, not the
// settings, so this is checked here rather than when the settings are read,
// for every app in MEMBER_READERS_FILE.
func (s *Server) domainGroupReads(ctx context.Context) map[string][]string {
	out := map[string][]string{}
	for _, r := range s.members.readers {
		for _, g := range r.groups {
			if kind, ok, err := s.store.GroupKind(ctx, g); err == nil && ok && kind == store.GroupKindDomain {
				out[r.app] = append(out[r.app], g)
			}
		}
	}
	return out
}

// logDomainGroupReads logs, once at start-up, every reader listed for a
// domain group.
func (s *Server) logDomainGroupReads(ctx context.Context) {
	found := s.domainGroupReads(ctx)
	apps := make([]string, 0, len(found))
	for app := range found {
		apps = append(apps, app)
	}
	slices.Sort(apps)
	for _, app := range apps {
		slog.Error("member readers: an app is listed to read a domain group; a domain group has no member list, so the gateway refuses reads of it", "app", app, "groups", strings.Join(found[app], ", "))
	}
}

func membersError(w http.ResponseWriter, status int, msg string) {
	writeMembersJSON(w, status, map[string]string{"error": msg})
}

func writeMembersJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
