// The response to a restore of the database (internal/restoreguard, G87).

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// restoreKey is the cutoff a restore writes. A passkey challenge minted at
// or before it is refused (challengeAfterRestore). It has no "@", so it is
// never a person's address.
const restoreKey = "restore"

// restoreWatchEvery is how often a running gateway checks for a restore
// and moves its generation on.
var restoreWatchEvery = time.Minute

// restoreProblemEvery is how often a guard that cannot use its directory is
// logged while the gateway runs.
var restoreProblemEvery = time.Hour

// GuardRestores checks for a restore at a start, before anything is served,
// and responds to one: it makes the recorded removals again, signs everyone
// out, makes every outstanding code, setup code, passkey challenge and
// invitation unusable, records it in the admin log and emails the
// administrators. Only then is the guard settled, so a start that stops
// part-way responds again at the next. A failed check is logged and never
// stops the start; a failure to sign everyone out after a restore does.
func (s *Server) GuardRestores(ctx context.Context, g *restoreguard.Guard) error {
	// An authenticator is named in the ledger by its opened secret, which a
	// key rotation's re-seal does not change.
	g.SetSecretID(restoreguard.SecretIDWith(s.secrets.Open))
	// The ledger's lines are sealed with the same keys, so that its copy off
	// the server reveals nothing and cannot be forged.
	if !g.HasKeys() {
		g.SetKeyring(s.secrets.Seal, s.secrets.Open)
	}
	v, entries, err := g.Check(ctx)
	if err != nil {
		slog.Error(restoreguard.LogCheck, "err", logErr(err))
		return nil
	}
	if !v.Restored {
		if err := g.Settle(ctx, time.Time{}); err != nil {
			slog.Error(restoreguard.LogWrite, "err", logErr(err))
		}
		return nil
	}
	if err := s.respondToRestore(ctx, g, v, entries); err != nil {
		return err
	}
	if err := g.Settle(ctx, s.now()); err != nil {
		slog.Error(restoreguard.LogWrite, "err", logErr(err))
	}
	return nil
}

func (s *Server) respondToRestore(ctx context.Context, g *restoreguard.Guard, v restoreguard.Verdict, entries []restoreguard.Entry) error {
	now := s.now()
	backupAt := v.BackupAt
	if backupAt.IsZero() {
		// A database from before the guard: its newest admin log entry
		// was written before the backup was taken.
		if ev, err := s.store.ListAdminEvents(ctx, 1, 0); err == nil && len(ev) == 1 {
			backupAt = ev[0].CreatedAt
		}
	}
	slog.Warn(restoreguard.LogFound, "reason", v.Reason, "backup_at", backupAt, "record_reaches_back", v.Known)

	rep := g.Replay(ctx, entries)
	rep.UpTo = restoreguard.UpTo(entries, v)
	s.forgetRoles()
	s.markGroupsChanged(now)

	s.live.mu.RLock()
	sessions := 0
	for _, x := range s.live.byID {
		if x.Kind != session.KindSmoke {
			sessions++
		}
	}
	s.live.mu.RUnlock()
	var voided store.Voided
	err := s.revokeAnd(ctx, []string{everyoneKey, restoreKey}, func(*store.Session) bool { return true }, now, func() error {
		var err error
		voided, err = g.Void(ctx, now)
		return err
	})
	if err != nil {
		return err
	}
	slog.Warn(restoreguard.LogDone, "sessions", sessions, "codes", voided.Codes, "setup_codes", voided.SetupCodes,
		"invitations", voided.Invitations, "repeated", rep.Entries-rep.Failed, "failed", rep.Failed, "record_reaches_back", v.Known)

	if err := s.store.RecordAdminEvent(ctx, store.AdminEvent{
		Actor: restoreguard.ActorRestoreDetected, Action: store.AdminActionRestoreDetected,
		Detail: strconv.Itoa(sessions), CreatedAt: now,
	}); err != nil {
		slog.Error("record admin event", "action", store.AdminActionRestoreDetected, "err", logErr(err))
	}
	for _, to := range s.cfg.AdminEmails {
		msg := s.restoreEmail(to, v, backupAt, voided, rep, now)
		s.sendNotice("restore notice to "+to, func(ctx context.Context) error { return s.sender.Send(ctx, msg) })
	}
	return nil
}

// inWords is "one open invitation" or "four open invitations".
func inWords(n int, one, many string) string {
	return numberWord(n) + " " + pluralWord(n, one, many)
}

// restoreParas are the restore email's paragraphs, in order.
func (s *Server) restoreParas(v restoreguard.Verdict, backupAt time.Time, voided store.Voided, rep restoreguard.Replayed, now time.Time) []string {
	p := []string{
		fmt.Sprintf(restoreguard.MsgEmailFound, s.noticeStamp(now)),
		restoreguard.MsgEmailVoided,
	}
	if voided.Invitations > 0 {
		p = append(p, fmt.Sprintf(restoreguard.MsgEmailInvitations, inWords(voided.Invitations, "open invitation", "open invitations")))
	}
	switch {
	case !v.BackupAt.IsZero():
		p = append(p, fmt.Sprintf(restoreguard.MsgEmailBackupAt, s.noticeStamp(v.BackupAt)))
	case !backupAt.IsZero():
		p = append(p, fmt.Sprintf(restoreguard.MsgEmailBackupAfter, s.noticeStamp(backupAt)))
	}
	switch {
	case !v.Known:
		p = append(p, restoreguard.MsgEmailNoRecord)
	case v.Partial:
		// Only the removals up to where the record provably reaches; the
		// later ones are made again all the same.
		n := "the " + inWords(rep.UpTo, "removal", "removals")
		if rep.UpTo == 0 {
			n = "no removals"
		}
		p = append(p, fmt.Sprintf(restoreguard.MsgEmailRepeatedUpTo, n, s.noticeStamp(v.ReachesTo)))
	case rep.Entries == 0:
		p = append(p, restoreguard.MsgEmailNoRemovals)
	default:
		p = append(p, fmt.Sprintf(restoreguard.MsgEmailRepeated, "the "+inWords(rep.Entries, "removal", "removals")))
	}
	if rep.CardsLost > 0 {
		p = append(p, fmt.Sprintf(restoreguard.MsgEmailCardsLost, inWords(rep.CardsLost, "card", "cards")))
	}
	if rep.Authenticators > 0 {
		p = append(p, fmt.Sprintf(restoreguard.MsgEmailAuthenticators, inWords(rep.Authenticators, "authenticator", "authenticators")))
	}
	if rep.Failed > 0 {
		p = append(p, fmt.Sprintf(restoreguard.MsgEmailReplayFailed, inWords(rep.Failed, "removal", "removals")))
	}
	return p
}

func (s *Server) restoreEmail(to string, v restoreguard.Verdict, backupAt time.Time, voided store.Voided, rep restoreguard.Replayed, now time.Time) email.Message {
	paras := s.restoreParas(v, backupAt, voided, rep, now)
	blocks := make([]emailBlock, 0, len(paras))
	for _, p := range paras {
		blocks = append(blocks, para(p))
	}
	return email.Message{
		To: to, Subject: restoreguard.MsgEmailSubject,
		Text: strings.Join(paras, "\n\n") + "\n",
		HTML: s.renderNoticeHTML(restoreguard.MsgEmailSubject, paras[0], blocks, now),
	}
}

// StartRestoreWatch checks for a restore once a minute while the gateway
// runs, and moves the generation on. A restore found here means the
// database was replaced or marked under the running gateway, whose memory
// no longer matches it: stop is called, and the gateway exits so that it is
// started again and responds with nothing held over.
func (s *Server) StartRestoreWatch(ctx context.Context, g *restoreguard.Guard, stop func()) {
	go func() {
		t := time.NewTicker(restoreWatchEvery)
		defer t.Stop()
		logged := s.now()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			// A guard that cannot use its directory says so every hour, not
			// only at the start.
			if err := g.Problem(); err != nil && s.now().Sub(logged) >= restoreProblemEvery {
				slog.Error(restoreguard.LogUnusable, "err", logErr(err))
				logged = s.now()
			}
			v, err := g.Tick(ctx)
			switch {
			case v.Restored:
				slog.Error(restoreguard.LogLive, "reason", v.Reason)
				stop()
				return
			case errors.Is(err, restoreguard.ErrChanged):
				// Read again, and judged, at the next tick.
			case err != nil:
				slog.Error(restoreguard.LogWrite, "err", logErr(err))
			}
		}
	}()
}

// challengeAfterRestore reports whether a passkey challenge was minted after
// the last restore, if there has been one. A challenge minted before it may
// have been used already, in a part of the database's history the restore
// took away.
func (s *Server) challengeAfterRestore(ch *session.PasskeyChallenge) bool {
	l := s.live
	l.mu.RLock()
	cut, ok := l.cutoffs[restoreKey]
	l.mu.RUnlock()
	return !ok || ch.Minted > cut
}
