package restoreguard

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/logsafe"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Replayed counts what Replay made again.
type Replayed struct {
	Entries        int // entries given
	UpTo           int // of them, those a partial record reaches to (UpTo); set by the caller
	Failed         int // entries that could not be made again
	CardsLost      int // cards withdrawn because their replacement was lost
	Authenticators int // authenticators removed again
}

// Replay makes each entry's removal again, in order, on the database
// itself (not through Wrap, so nothing is recorded twice). Each removal is
// idempotent: one already made, or of something the restored database does
// not hold, changes nothing. A removal that fails is logged and counted, and
// the rest carry on.
func (g *Guard) Replay(ctx context.Context, entries []Entry) Replayed {
	registryFrozen.Store(true)
	out := Replayed{Entries: len(entries)}
	for _, e := range entries {
		if err := g.replayOne(ctx, e, &out); err != nil {
			out.Failed++
			args := make([]string, len(e.Args))
			for i, a := range e.Args {
				args[i] = logsafe.Value(a)
			}
			slog.Error(LogReplayFailed, "kind", logsafe.Value(e.Kind), "args", args, "err", logsafe.Err(err))
		}
	}
	return out
}

// extraKind is a removal a build adds to the ledger (RegisterReplay).
type extraKind struct {
	args int
	fn   func(ctx context.Context, db DB, args []string) error
}

// extraKinds are the removals RegisterReplay added. It is written only
// before the first guard is opened (registryFrozen), so it is read without
// a lock.
var extraKinds = map[string]extraKind{}

// registryFrozen is set by Open and Replay: from then on RegisterReplay
// panics, so the kinds a replay knows are fixed before any ledger is read.
var registryFrozen atomic.Bool

// RegisterReplay adds a kind of removal that Replay makes again with fn,
// given entries of exactly args arguments. A demonstration build registers
// its workspace revocation this way, from an init function, so the standard
// build knows no such kind. Registering a kind twice, or one of the
// built-in kinds, or registering one after a guard has been opened or a
// replay made, panics. An entry of a kind nobody registered fails at
// replay, logged and counted, never skipped.
func RegisterReplay(kind string, args int, fn func(ctx context.Context, db DB, args []string) error) {
	if registryFrozen.Load() {
		panic("restoreguard: " + kind + " is registered after a guard was opened")
	}
	switch kind {
	case KindPasskey, KindCard, KindCardReplaced, KindAuthenticator, KindMember, KindSync, KindGroup,
		KindInclude, KindDomain, KindRole, KindRoleUntil, KindReader, KindGuest, KindCheckpoint, KindVoid,
		KindWorkspace, KindWorkspaceMember, KindWorkspaceRole, KindWorkspaceCreated, "":
		panic("restoreguard: " + kind + " is a built-in kind")
	}
	if _, dup := extraKinds[kind]; dup {
		panic("restoreguard: " + kind + " is registered twice")
	}
	extraKinds[kind] = extraKind{args, fn}
}

func (g *Guard) replayOne(ctx context.Context, e Entry, out *Replayed) error {
	db := g.db
	if x, ok := extraKinds[e.Kind]; ok {
		if len(e.Args) != x.args {
			return fmt.Errorf("an entry of kind %q with %d arguments", e.Kind, len(e.Args))
		}
		return x.fn(ctx, db, e.Args)
	}
	want := map[string]int{
		KindPasskey: 1, KindCard: 1, KindCardReplaced: 1, KindAuthenticator: 2, KindMember: 2,
		KindGroup: 1, KindInclude: 2, KindDomain: 2, KindRole: 4, KindRoleUntil: 5, KindReader: 2,
		KindWorkspace: 2, KindWorkspaceRole: 4, KindWorkspaceCreated: 2,
	}
	n, known := want[e.Kind]
	var bad bool
	switch {
	case e.Kind == KindSync:
		bad = len(e.Args) < 2
	case e.Kind == KindWorkspaceMember:
		bad = len(e.Args) != 3 && len(e.Args) != 4
	case e.Kind == KindGuest:
		bad = len(e.Args) < 1
	case !known:
		bad = true
	default:
		bad = len(e.Args) != n
	}
	if bad {
		return fmt.Errorf("an entry of kind %q with %d arguments", e.Kind, len(e.Args))
	}
	a := e.Args
	switch e.Kind {
	case KindPasskey:
		id, err := base64.RawURLEncoding.DecodeString(a[0])
		if err != nil {
			return err
		}
		p, ok, err := db.PasskeyByCredentialID(ctx, id)
		if err != nil || !ok {
			return err
		}
		_, err = db.DeletePasskey(ctx, p.Email, p.ID)
		return err
	case KindCard, KindCardReplaced:
		c, ok, err := db.LookupBreakGlassByTokenHash(ctx, a[0])
		if err != nil || !ok || c.Status != store.BreakGlassActive {
			return err
		}
		if err := db.RevokeBreakGlassCode(ctx, c.ID); err != nil {
			return err
		}
		if e.Kind == KindCardReplaced {
			out.CardsLost++
		}
		return nil
	case KindAuthenticator:
		// Only the secret that was replaced or removed: a newer one, set up
		// before the backup was taken, stays.
		cur, ok, err := db.GetTOTPSecret(ctx, a[0])
		if err != nil || !ok || g.idOf(cur) != a[1] {
			return err
		}
		if err := db.DeleteTOTPSecret(ctx, a[0]); err != nil {
			return err
		}
		out.Authenticators++
		return nil
	case KindMember:
		return db.RemoveGroupMember(ctx, a[0], a[1])
	case KindSync:
		for _, addr := range a[1:] {
			if err := db.RemoveGroupMember(ctx, a[0], addr); err != nil {
				return err
			}
		}
		return nil
	case KindGroup:
		err := db.DeleteGroup(ctx, a[0])
		if errors.Is(err, store.ErrGroupHoldsRoles) {
			// A role given to the group before the backup and taken after
			// it is recorded (and made again) before the deletion; one
			// still held was given after the deletion's entry, so the
			// group stays.
			return nil
		}
		return err
	case KindInclude:
		return db.RemoveGroupInclude(ctx, a[0], a[1])
	case KindDomain:
		return db.RemoveGroupDomain(ctx, a[0], a[1])
	case KindRole:
		return db.ApplyRoleChanges(ctx, nil, []store.RoleAssignment{{App: a[0], Role: a[1], Kind: a[2], Ref: a[3]}}, nil)
	case KindRoleUntil:
		// Only ever an earlier end: an assignment that ends sooner already,
		// or is not there, is left alone.
		n, err := strconv.ParseInt(a[4], 10, 64)
		if err != nil {
			return err
		}
		until := time.Unix(n, 0)
		cur, err := db.ListRoleAssignments(ctx, a[0])
		if err != nil {
			return err
		}
		for _, c := range cur {
			if keyOf(c) != (roleKey{a[0], a[1], a[2], a[3]}) || !narrows(c.Until, until) {
				continue
			}
			next := c
			next.Until = until
			return db.ApplyRoleChanges(ctx, []store.RoleAssignment{next}, []store.RoleAssignment{c}, nil)
		}
		return nil
	case KindReader:
		_, err := db.WithdrawMemberReader(ctx, a[0], a[1])
		return err
	case KindGuest:
		// The lists the deletion took the guest off, and no other: a feed's
		// list, which the deletion kept, stays.
		lists := a[1:]
		_, err := db.DeleteGuestAccount(ctx, a[0], func(g string) bool { return !slices.Contains(lists, g) })
		return err
	case KindWorkspaceCreated:
		return db.ReserveWorkspaceID(ctx, a[0], a[1], time.Unix(e.At, 0))
	case KindWorkspace:
		return db.RetireWorkspace(ctx, a[0], a[1], time.Unix(e.At, 0), nil)
	case KindWorkspaceMember:
		if len(a) == 4 {
			n, err := strconv.ParseInt(a[3], 10, 64)
			if err != nil {
				return err
			}
			return db.NarrowWorkspaceMember(ctx, a[0], a[1], a[2], time.Unix(n, 0))
		}
		return db.RemoveWorkspaceMember(ctx, a[0], a[1], a[2], nil)
	case KindWorkspaceRole:
		return db.TakeWorkspaceRole(ctx, a[0], a[1], a[2], a[3], nil)
	}
	return nil
}
