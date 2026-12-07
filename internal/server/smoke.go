// The deploy check's smoke session (G93). After each container switch, the
// platform's hook runs `/app -smoke-session` inside the gateway's container,
// which asks this handler over loopback for a session, and then shows that
// the chain in front of an app works: a guarded route with the session's
// cookie is sent to the denial page.
//
// The session holds nothing. Its kind is smoke and its label is not an
// address, so no grant, list or form can name it; policy.Decide refuses it at
// every guard before reading any grant; it is never renewed; and outside
// /verify it is no session at all (readSession), so no page, listing or count
// shows it. It lives for two minutes, and at most one is live: a new one
// replaces the last. It ends with everyone's sessions, at Sign out everyone
// and after a restore, as any session does.

package server

import (
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

const (
	// smokeLabel stands in a smoke session's address. It has no "@", so it
	// is not an address, and no administrator's form accepts it.
	smokeLabel = "smoke:deploy"
	// smokeTTL is a smoke session's whole life: it is never renewed.
	smokeTTL = 2 * time.Minute
)

// smokeSessionAnswer is what the mint answers, and what -smoke-session prints.
type smokeSessionAnswer struct {
	Cookie    string `json:"cookie"`
	Value     string `json:"value"`
	Expires   string `json:"expires"`
	PublicURL string `json:"public_url"`
}

// handleSmokeSession starts a smoke session for the deploy check, in place of
// any smoke session already live. It answers only a POST whose TCP peer is
// loopback and that came through no proxy: a process inside the gateway's
// own container, which only root or the docker group on the box can start.
// Every other request is answered 404, as an absent route is. Caddy and every
// app reach the gateway from other containers, so never from loopback.
func (s *Server) handleSmokeSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !fromLoopback(r) || forwarded(r) {
		http.NotFound(w, r)
		return
	}
	now := s.now()
	token, x, err := s.newSessionRow(r, session.Identity{Email: smokeLabel, Kind: session.KindSmoke}, smokeTTL, now)
	if err == nil {
		l := s.live
		l.write.Lock()
		// At most one: the platform's deploys run one at a time, so a smoke
		// session still live belongs to a check that has finished or died,
		// and refusing would only block the next deploy until it expired.
		_, err = s.endSessionsLocked(r.Context(), func(x *store.Session) bool { return x.Kind == session.KindSmoke })
		if err == nil {
			x.ID, err = s.store.CreateSession(r.Context(), x)
		}
		if err == nil {
			l.add(&x)
		}
		l.write.Unlock()
	}
	if err != nil {
		slog.Error("smoke session", "err", logErr(err))
		http.Error(w, "the smoke session could not be saved", http.StatusInternalServerError)
		return
	}
	slog.Info("smoke session started", "session", x.ID, "expires", x.Expires.UTC().Format(time.RFC3339))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(smokeSessionAnswer{
		Cookie:    s.sessions.SessionName(),
		Value:     token,
		Expires:   x.Expires.UTC().Format(time.RFC3339),
		PublicURL: s.cfg.PublicURL,
	})
}

// fromLoopback reports whether the request's TCP peer is a loopback address.
// It reads the connection's own address, never X-Forwarded-For.
func fromLoopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// forwarded reports whether the request carries a forwarding header, which
// only a proxy adds: the members listener's list (members_api.go) and any
// other X-Forwarded-* header.
func forwarded(r *http.Request) bool {
	for k := range r.Header {
		if k == "Forwarded" || k == "X-Real-Ip" || strings.HasPrefix(k, "X-Forwarded-") {
			return true
		}
	}
	return false
}

// countListed is how many of rows are sessions a listing or count shows:
// every one but a smoke session.
func countListed(rows []store.Session) int {
	n := 0
	for _, x := range rows {
		if x.Kind != session.KindSmoke {
			n++
		}
	}
	return n
}
