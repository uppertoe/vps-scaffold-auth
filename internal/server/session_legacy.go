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
// the session_cutoffs rows other than groupsKey, after 6 January 2027: no old
// cookie can be converted after legacyCutoff plus legacyLongestTTL
// (30 December 2026 12:00Z), since none may claim a later expiry. The test
// TestOldCookieConversionIsRemovedAfter6January2027 is the reminder.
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
// SESSION_SECRET, and is refused. legacyForged refuses the rest of what a
// forger could claim (an admin step after the cookie's issue, a lifetime or
// an expiry no genuine cookie had), so the route closes by itself on
// 30 December 2026 12:00Z, when no old cookie can still be unexpired. A
// cookie converted before then is a session like any other: SESSION_MAX_AGE
// from its claimed sign-in ends it, and "Sign out everyone" ends it at once.
var legacyCutoff = time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)

// legacyLongestTTL is the longest lifetime a genuine old cookie could carry:
// every live gateway had SESSION_REMEMBER_TTL at 720h when it last issued
// one, and no other lifetime (SESSION_TTL, a break-glass card's) was longer.
// No genuine old cookie therefore expires after legacyCutoff plus it,
// 30 December 2026 12:00Z, and none is converted after that.
const legacyLongestTTL = 720 * time.Hour

// legacyLongestCardTTL is the longest a break-glass card's old cookie could
// last: the build before the sessions table capped a card's session at 12
// hours on every path (maxBreakGlassTTL, from the setting or the database).
const legacyLongestCardTTL = 12 * time.Hour

// legacyForged reports whether an old cookie holds what no build before the
// sessions table could have written, and so was signed by someone holding
// SESSION_SECRET. That build set Iat to the moment it issued the cookie, its
// expiry to Iat plus its TTL, and Step to the moment of an earlier admin
// step, so Step is never after Iat. The checks on Auth and Iat against
// legacyCutoff are in legacyEnded; with them, Step before Iat already puts
// Step before the cutoff, and the check on the cutoff here keeps this
// function's refusals complete on their own.
func legacyForged(id *session.Identity, exp time.Time) bool {
	cut := legacyCutoff.Unix()
	if id.Step > id.Iat || id.Step >= cut {
		return true
	}
	// The sign-in time was the issue time at sign-in, and was carried
	// unchanged through each renewal, so it is never after Iat.
	if id.Auth > id.Iat {
		return true
	}
	// A card's session always carried its lifetime, capped on every path
	// at legacyLongestCardTTL, and was never renewed.
	if id.Kind == session.KindBreakGlass && (id.TTL <= 0 || id.TTL > int64(legacyLongestCardTTL.Seconds())) {
		return true
	}
	if id.TTL < 0 || id.TTL > int64(legacyLongestTTL.Seconds()) {
		return true
	}
	// The expiry was Iat plus the TTL, in whole seconds; one second is
	// allowed for a TTL that was not a whole number of seconds.
	if id.TTL > 0 && exp.Unix() > id.Iat+id.TTL+1 {
		return true
	}
	return exp.After(legacyCutoff.Add(legacyLongestTTL))
}

// everyoneKey is the cutoff "sign out everyone" writes. It has no "@", so it
// is never a person's address.
const everyoneKey = "everyone"

// convertLegacy converts an old-format cookie value. A nil session with no
// error means the cookie is not, or is no longer, a session.
func (s *Server) convertLegacy(r *http.Request, value, token string, now time.Time) (*store.Session, error) {
	id, exp, ok := s.sessions.ReadLegacySession(value, now)
	if !ok || !knownSessionKind(id.Kind) || legacyForged(id, exp) {
		return nil, nil
	}
	// The row's lifetime is capped at the longest a genuine old cookie could
	// hold, for a cookie with no lifetime of its own on a gateway whose
	// SESSION_TTL is now longer. Its expiry needs no cap: legacyForged has
	// refused any expiry after legacyCutoff plus that lifetime.
	ttl := min(s.sessions.SessionTTL(id), legacyLongestTTL)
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
