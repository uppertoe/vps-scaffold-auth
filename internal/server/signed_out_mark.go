// The sign-out mark for a session that was ended elsewhere.

package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The sites on the cookie domain delete the staff pages they saved, and the
// list of pages recently viewed, when they see the sign-out mark
// (session.SignedOutCookie). A person's own sign-out sets it at once. A
// session ended anywhere else (by an administrator, by "Sign out
// everywhere" or ending other sessions, or by removing the passkey or
// withdrawing the card behind it) cannot reach the browser that holds it, so
// the gateway records the ending and sets the mark the next time that browser
// is sent to sign in. A session that simply expires is not recorded and sets
// no mark: the sites keep their saved pages for offline reading, as the owner
// chose.

// recordEnded records rows as ended at now, under the write lock, before
// they are deleted. A failure is logged and the sessions are still ended:
// ending them matters more than the mark.
func (s *Server) recordEnded(ctx context.Context, rows []store.Session, now time.Time) {
	if len(rows) == 0 {
		return
	}
	xs := make([]store.EndedSession, 0, len(rows))
	for _, x := range rows {
		xs = append(xs, store.EndedSession{Hash: x.Hash, At: now, Until: x.Expires})
	}
	if err := s.store.RecordEndedSessions(ctx, xs); err != nil {
		log.Printf("record ended sessions: %v", logErr(err))
		return
	}
	l := s.live
	l.mu.Lock()
	for _, x := range xs {
		// The latest ending wins: a session recorded as ended whose deletion
		// failed, and that is ended again later, is marked at the later
		// time, so the sites delete everything saved before it.
		if cur, ok := l.ended[string(x.Hash)]; !ok || x.At.After(cur.At) {
			l.ended[string(x.Hash)] = x
		}
	}
	l.mu.Unlock()
}

// endedAt reports when the session the request's cookie names was ended, if
// it was ended rather than left to expire and would not yet have expired.
// An old-format cookie is never looked up.
func (s *Server) endedAt(r *http.Request, now time.Time) (time.Time, bool) {
	value, ok := s.sessions.SessionToken(r)
	if !ok || session.IsLegacy(value) {
		return time.Time{}, false
	}
	h := session.TokenHash(value)
	l := s.live
	l.mu.RLock()
	x, found := l.ended[string(h)]
	// A session recorded as ended whose deletion then failed is still live,
	// and is not marked.
	_, live := l.byHash[string(h)]
	l.mu.RUnlock()
	if !found || live || !now.Before(x.Until) {
		return time.Time{}, false
	}
	return x.At, true
}

// markIfEnded sets the sign-out mark, at the time the session ended, when
// the request carries the cookie of an ended session and no mark as recent.
// It is called only on a response that sends the browser to sign in.
func (s *Server) markIfEnded(w http.ResponseWriter, r *http.Request, now time.Time) {
	at, ok := s.endedAt(r, now)
	if !ok {
		return
	}
	for _, c := range r.Cookies() {
		if c.Name != session.SignedOutCookie {
			continue
		}
		// A site takes the latest mark it sees, so one as recent as the
		// ending already asks it to delete everything saved before then.
		if v, err := strconv.ParseInt(c.Value, 10, 64); err == nil && v >= at.Unix() {
			return
		}
	}
	s.sessions.MarkSignedOut(w, at)
}
