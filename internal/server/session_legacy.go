package server

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The conversion of old-format session cookies, which carried the whole
// identity in a signed envelope and kept no record on the gateway. This file
// goes, with session.ReadLegacySession, the cutoff writes in endSessions and
// the session_cutoffs rows other than groupsKey, once SESSION_MAX_AGE has
// passed since legacyCutoff: no old cookie can be honoured after that, since
// none outlives SESSION_MAX_AGE from its sign-in. The test
// TestOldCookieConversionIsRemovedAfter1March2027 is the reminder.
// signInEnded's check of the stored cutoffs, to the second, goes with them;
// its check of cutoffAt, written in memory by every ending, stays.
//
// An old cookie is checked as it always was (signature, purpose, expiry,
// SESSION_MAX_AGE, and the cutoffs: "sign out on every device", an
// authenticator replaced, a passkey removed, a card withdrawn, and "sign out
// everyone"). If it passes, it becomes a session row keeping its sign-in time,
// expiry, groups, passkey and card, under a token derived from the old cookie
// (MigratedToken), so parallel requests with the same old cookie reach the
// same row. The conversion is recorded until the old cookie's own expiry, so
// once the row is deleted the old cookie is refused rather than converted
// again.

// legacyCutoff is the latest sign-in an old-format cookie may claim and still
// be converted. Every genuine old cookie was issued by a build from before the
// sessions table (a718dd1, merged on 27 November 2026 and first released in
// image revision 4a7862e; fe907f6, the release before, does not contain it).
// Each live gateway had moved to a build including it by these times (UTC),
// each the first successful deploy after the server's image pin moved:
//
//   - the first server: image 1d892d3f… (revision 4a7862e), deployed
//     27 November 2026 12:21Z;
//   - the second server: the same image, deployed 27 November 12:25Z;
//   - the third server's first gateway: the same image pinned on 27 November
//     12:26Z, but its deploy failed; the next successful deploy was on
//     28 November 2026 11:42Z (image c7eeb619…, revision 06f5625);
//   - the third server's second gateway: first pinned on 30 November 2026,
//     to image c7eeb619… (revision 06f5625), so it never issued an old
//     cookie.
//
// The latest of these, 28 November 11:42Z, plus two days for any deploy lag,
// rounded up, is 30 November 2026 12:00Z. An old cookie whose sign-in or issue
// time is not before it can only have been signed by someone holding
// SESSION_SECRET, and is refused. A forged cookie must therefore claim a
// sign-in before the cutoff, so SESSION_MAX_AGE ends it, and the route closes
// by itself once SESSION_MAX_AGE has passed since the cutoff: at the latest on
// 28 February 2027 12:00Z, with the longest cap on a live server (90 days).
var legacyCutoff = time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)

// everyoneKey is the cutoff "sign out everyone" writes. It has no "@", so it
// is never a person's address.
const everyoneKey = "everyone"

// convertLegacy converts an old-format cookie value. A nil session with no
// error means the cookie is not, or is no longer, a session.
func (s *Server) convertLegacy(r *http.Request, value, token string, now time.Time) (*store.Session, error) {
	id, exp, ok := s.sessions.ReadLegacySession(value, now)
	if !ok || !knownSessionKind(id.Kind) {
		return nil, nil
	}
	ttl := s.sessions.SessionTTL(id)
	x := store.Session{
		Hash: session.TokenHash(token), Email: id.Email, Kind: id.Kind, Groups: id.Groups,
		TOTP: id.TOTP, Step: id.Step, Passkey: id.PK, Card: id.Card,
		SignedIn: time.Unix(id.Auth, 0), Renewed: time.Unix(id.Iat, 0), TTL: ttl,
		Expires: exp, LastSeen: now, Device: deviceSummary(r.UserAgent()),
	}
	if max := s.cfg.SessionMaxAge; max > 0 && x.Expires.After(x.SignedIn.Add(max)) {
		x.Expires = x.SignedIn.Add(max)
	}
	// A refusal is decided first from memory, without the write lock: the
	// cutoffs and the refused cookies only ever grow, so what they refuse
	// now stays refused. A refused old cookie sent in a loop therefore
	// never queues sign-ins and renewals behind it.
	l := s.live
	l.mu.RLock()
	until, gone := l.refused[string(x.Hash)]
	ended := legacyEnded(id, l.cutoffs, s.cfg.SessionMaxAge, now)
	l.mu.RUnlock()
	if ended || (gone && now.Before(until)) {
		return nil, nil
	}
	// An acceptance is decided under the lock every revocation takes
	// (revokeAnd), so a revocation lands either before the cutoffs are
	// read, and refuses the cookie, or after the row is made, and deletes
	// it.
	l.write.Lock()
	defer l.write.Unlock()
	refuse := func() (*store.Session, error) {
		l.mu.Lock()
		l.refused[string(x.Hash)] = exp
		l.mu.Unlock()
		return nil, nil
	}
	// Another request with the same cookie may have converted it meanwhile.
	l.mu.RLock()
	got := l.byHash[string(x.Hash)]
	var cp store.Session
	if got != nil {
		cp = *got
	}
	l.mu.RUnlock()
	if got != nil {
		return &cp, nil
	}
	cut, err := s.store.ListSessionCutoffs(r.Context())
	if err != nil {
		slog.Error("session conversion", "err", logErr(err))
		return nil, errSessionsUnavailable
	}
	if legacyEnded(id, cut, s.cfg.SessionMaxAge, now) {
		return refuse()
	}
	// A passkey removed before its removal wrote a cutoff (early November
	// 2026) ended its sessions only at renewal; its old cookies are refused
	// here.
	if err := s.grantStillValid(r.Context(), session.Identity{Email: id.Email, PK: id.PK}); errors.Is(err, errGrantGone) {
		return refuse()
	} else if err != nil {
		slog.Error("session conversion", "err", logErr(err))
		return nil, errSessionsUnavailable
	}
	var ok2 bool
	x.ID, ok2, err = s.store.CreateMigratedSession(r.Context(), x, exp)
	if err != nil {
		slog.Error("session conversion", "email", logValue(id.Email), "err", logErr(err))
		return nil, errSessionsUnavailable
	}
	if !ok2 {
		return refuse() // converted before, and since ended
	}
	l.add(&x)
	cp = x
	return &cp, nil
}

// legacyEnded reports whether an old-format session has ended: it claims a
// sign-in or issue time at or after legacyCutoff, it is older than
// SESSION_MAX_AGE, or a cutoff for its person, its passkey, its card or
// everyone was written at or after its sign-in.
func legacyEnded(id *session.Identity, cut map[string]int64, maxAge time.Duration, now time.Time) bool {
	// No genuine old cookie was signed in or issued at or after the cutoff.
	if id.Auth >= legacyCutoff.Unix() || id.Iat >= legacyCutoff.Unix() {
		return true
	}
	// A session from before the sign-in time was recorded (Auth 0, or 1 once
	// renewed) counts as signed in at the start of time: it is past any
	// maximum age and before any cutoff, so it ends and the person signs in
	// again once.
	auth := id.Auth
	if auth <= 1 {
		return true
	}
	if maxAge > 0 && now.Unix()-auth > int64(maxAge.Seconds()) {
		return true
	}
	if at, ok := cut[everyoneKey]; ok && auth <= at {
		return true
	}
	if id.Kind != session.KindBreakGlass {
		if at, ok := cut[id.Email]; ok && id.Email != groupsKey && auth <= at {
			return true
		}
	}
	if id.PK != 0 {
		if _, removed := cut[passkeyKey(id.PK)]; removed {
			return true
		}
	}
	if id.Kind == session.KindBreakGlass {
		// A break-glass session with no card predates the card being
		// recorded; it ends at its own short lifetime.
		if at, ok := cut[cardKey(id.Card)]; id.Card != 0 && ok && auth <= at {
			return true
		}
	}
	return false
}
