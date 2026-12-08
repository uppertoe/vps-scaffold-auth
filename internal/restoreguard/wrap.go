package restoreguard

import (
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Wrap returns st with every removal recorded in the ledger as an intent
// before it is made, and voided if it fails, under the guard's lock
// (Revoke), and the generation moved on after it. The server is given the
// wrapped store, so every handler that removes a passkey, a card, an
// authenticator, a role or a membership is recorded without knowing it.
func (g *Guard) Wrap(st store.Store) store.Store {
	return &recording{Store: st, g: g}
}

type recording struct {
	store.Store
	g *Guard
}

func credKey(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

func one(kind string, args ...string) []Removal { return []Removal{{Kind: kind, Args: args}} }

func (r *recording) DeletePasskey(ctx context.Context, email string, id int64) (bool, error) {
	var ok bool
	err := r.g.Revoke(ctx, func() ([]Removal, error) {
		p, found, err := r.Store.GetPasskey(ctx, id)
		if err != nil || !found || p.Email != email {
			return nil, err
		}
		return one(KindPasskey, credKey(p.CredentialID)), nil
	}, func() error {
		var err error
		ok, err = r.Store.DeletePasskey(ctx, email, id)
		return err
	})
	return ok, err
}

func (r *recording) DeletePasskeys(ctx context.Context, email string) (int, error) {
	var n int
	var listed []store.Passkey
	err := r.g.Revoke(ctx, func() ([]Removal, error) {
		var err error
		if listed, err = r.Store.ListPasskeys(ctx, email); err != nil {
			return nil, err
		}
		var out []Removal
		for _, p := range listed {
			out = append(out, Removal{Kind: KindPasskey, Args: []string{credKey(p.CredentialID)}})
		}
		return out, nil
	}, func() error {
		// The passkeys recorded, one by one, so that a passkey added in
		// between is never removed unrecorded: it stays, as if it had been
		// added just after.
		done := make([]bool, len(listed))
		for i, p := range listed {
			ok, err := r.Store.DeletePasskey(ctx, email, p.ID)
			if err != nil {
				return &PartialError{Done: done, Err: err}
			}
			done[i] = true
			if ok {
				n++
			}
		}
		return nil
	})
	return n, err
}

// DeleteGuestAccount records the lists the deletion takes the guest off
// (those keep does not keep), so that a replay keeps the memberships the
// deletion kept (a feed's).
func (r *recording) DeleteGuestAccount(ctx context.Context, email string, keep func(string) bool) (store.GuestDeletion, error) {
	var out store.GuestDeletion
	err := r.g.Revoke(ctx, func() ([]Removal, error) {
		groups, err := r.Store.GroupMembershipsOf(ctx, email)
		if err != nil {
			return nil, err
		}
		args := []string{email}
		for _, g := range groups {
			if keep == nil || !keep(g) {
				args = append(args, g)
			}
		}
		return one(KindGuest, args...), nil
	}, func() error {
		var err error
		out, err = r.Store.DeleteGuestAccount(ctx, email, keep)
		return err
	})
	return out, err
}

func (r *recording) cardChange(ctx context.Context, id int64, kind string, change func() error) error {
	return r.g.Revoke(ctx, func() ([]Removal, error) {
		c, found, err := r.Store.GetBreakGlassCode(ctx, id)
		if err != nil || !found || c.TokenHash == "" {
			return nil, err
		}
		return one(kind, c.TokenHash), nil
	}, change)
}

func (r *recording) RevokeBreakGlassCode(ctx context.Context, id int64) error {
	return r.cardChange(ctx, id, KindCard, func() error { return r.Store.RevokeBreakGlassCode(ctx, id) })
}

func (r *recording) RemintBreakGlassCode(ctx context.Context, id int64, newTokenEnc, newTokenHash string) error {
	return r.cardChange(ctx, id, KindCardReplaced, func() error {
		return r.Store.RemintBreakGlassCode(ctx, id, newTokenEnc, newTokenHash)
	})
}

// authenticatorChange records the secret an address holds before change, by
// its name (SetSecretID), so that a replay removes that secret and never a
// newer one. Nothing is recorded when there is none.
func (r *recording) authenticatorChange(ctx context.Context, email string, change func() error) error {
	return r.g.Revoke(ctx, func() ([]Removal, error) {
		old, had, err := r.Store.GetTOTPSecret(ctx, email)
		if err != nil || !had {
			return nil, err
		}
		return one(KindAuthenticator, email, r.g.idOf(old)), nil
	}, change)
}

func (r *recording) DeleteTOTPSecret(ctx context.Context, email string) error {
	return r.authenticatorChange(ctx, email, func() error { return r.Store.DeleteTOTPSecret(ctx, email) })
}

func (r *recording) ConfirmTOTPPending(ctx context.Context, p store.TOTPPending, admins []string, now time.Time) error {
	return r.authenticatorChange(ctx, p.Email, func() error { return r.Store.ConfirmTOTPPending(ctx, p, admins, now) })
}

// RecordReplacedAuthenticator records the change of an address's
// authenticator made by set, for the command line's -totp-enroll, whose
// store call is not part of store.Store.
func (g *Guard) RecordReplacedAuthenticator(ctx context.Context, st store.Store, email string, set func() error) error {
	return (&recording{Store: st, g: g}).authenticatorChange(ctx, email, set)
}

// simple records rs and runs change.
func (r *recording) simple(ctx context.Context, change func() error, rs []Removal) error {
	return r.g.Revoke(ctx, func() ([]Removal, error) { return rs, nil }, change)
}

func (r *recording) RemoveGroupMember(ctx context.Context, group, email string) error {
	return r.simple(ctx, func() error { return r.Store.RemoveGroupMember(ctx, group, email) }, one(KindMember, group, email))
}

func (r *recording) ApplyGroupSync(ctx context.Context, group string, add, remove []string, events []store.AdminEvent) error {
	if len(remove) == 0 {
		return r.Store.ApplyGroupSync(ctx, group, add, remove, events)
	}
	return r.simple(ctx, func() error { return r.Store.ApplyGroupSync(ctx, group, add, remove, events) },
		one(KindSync, append([]string{group}, remove...)...))
}

func (r *recording) DeleteGroup(ctx context.Context, name string) error {
	return r.simple(ctx, func() error { return r.Store.DeleteGroup(ctx, name) }, one(KindGroup, name))
}

func (r *recording) RemoveGroupInclude(ctx context.Context, group, included string) error {
	return r.simple(ctx, func() error { return r.Store.RemoveGroupInclude(ctx, group, included) }, one(KindInclude, group, included))
}

func (r *recording) RemoveGroupDomain(ctx context.Context, group, domain string) error {
	return r.simple(ctx, func() error { return r.Store.RemoveGroupDomain(ctx, group, domain) }, one(KindDomain, group, domain))
}

func (r *recording) WithdrawMemberReader(ctx context.Context, app, group string) (bool, error) {
	var ok bool
	err := r.simple(ctx, func() error {
		var err error
		ok, err = r.Store.WithdrawMemberReader(ctx, app, group)
		return err
	}, one(KindReader, app, group))
	return ok, err
}

type roleKey [4]string

func keyOf(a store.RoleAssignment) roleKey { return roleKey{a.App, a.Role, a.Kind, a.Ref} }

// narrows reports whether an end date of next is earlier than one of prev
// (zero: no end).
func narrows(prev, next time.Time) bool {
	return !next.IsZero() && (prev.IsZero() || next.Before(prev))
}

// ApplyRoleChanges records each assignment taken and not given back in the
// same change, and each given back with an earlier end date than it had
// (KindRoleUntil). An edit that keeps or extends the end date is not a
// removal.
func (r *recording) ApplyRoleChanges(ctx context.Context, give, take []store.RoleAssignment, events []store.AdminEvent) error {
	given := map[roleKey]store.RoleAssignment{}
	for _, a := range give {
		given[keyOf(a)] = a
	}
	return r.g.Revoke(ctx, func() ([]Removal, error) {
		// The end dates held before the change, for the edits.
		held := map[roleKey]store.RoleAssignment{}
		read := map[string]bool{}
		for _, a := range take {
			if _, edit := given[keyOf(a)]; !edit || read[a.App] {
				continue
			}
			cur, err := r.Store.ListRoleAssignments(ctx, a.App)
			if err != nil {
				return nil, err
			}
			for _, c := range cur {
				held[keyOf(c)] = c
			}
			read[a.App] = true
		}
		var out []Removal
		for _, a := range take {
			k := keyOf(a)
			next, edit := given[k]
			switch {
			case !edit:
				out = append(out, Removal{Kind: KindRole, Args: []string{a.App, a.Role, a.Kind, a.Ref}})
			case narrows(held[k].Until, next.Until):
				out = append(out, Removal{Kind: KindRoleUntil, Args: []string{a.App, a.Role, a.Kind, a.Ref, strconv.FormatInt(next.Until.Unix(), 10)}})
			}
		}
		return out, nil
	}, func() error { return r.Store.ApplyRoleChanges(ctx, give, take, events) })
}

// RemoveUnusedGrants records each person grant the access review takes
// away, and voids the intents of those it found given again meanwhile and
// kept, so that an automatic removal is made again after a restore.
func (r *recording) RemoveUnusedGrants(ctx context.Context, take []store.RoleAssignment, events []store.AdminEvent) ([]store.RoleAssignment, error) {
	var removed []store.RoleAssignment
	err := r.g.Revoke(ctx, func() ([]Removal, error) {
		var out []Removal
		for _, a := range take {
			out = append(out, Removal{Kind: KindRole, Args: []string{a.App, a.Role, store.AssignPerson, strings.ToLower(a.Ref)}})
		}
		return out, nil
	}, func() error {
		var err error
		if removed, err = r.Store.RemoveUnusedGrants(ctx, take, events); err != nil {
			return err
		}
		done := make([]bool, len(take))
		for i, a := range take {
			for _, x := range removed {
				if keyOf(x) == keyOf(a) && x.CreatedAt.Equal(a.CreatedAt) {
					done[i] = true
				}
			}
		}
		for _, d := range done {
			if !d {
				return &PartialError{Done: done}
			}
		}
		return nil
	})
	return removed, err
}

// CreateWorkspace records the creation before it commits (and voids the
// record if it fails, as for a removal), so that a restore from before it
// still keeps the ID from being given to another workspace.
func (r *recording) CreateWorkspace(ctx context.Context, w store.Workspace, e store.AdminEvent) error {
	return r.simple(ctx, func() error { return r.Store.CreateWorkspace(ctx, w, e) }, one(KindWorkspaceCreated, w.App, w.ID))
}

// RetireWorkspace records the retirement before it is made, so that a
// restore from before it retires the workspace again and never offers its
// ID to another.
func (r *recording) RetireWorkspace(ctx context.Context, app, id string, at time.Time, e *store.AdminEvent) error {
	return r.simple(ctx, func() error { return r.Store.RetireWorkspace(ctx, app, id, at, e) }, one(KindWorkspace, app, id))
}

// RemoveWorkspaceMember records the membership's removal, which takes the
// member's roles in that workspace with it.
func (r *recording) RemoveWorkspaceMember(ctx context.Context, app, ws, email string, e *store.AdminEvent) error {
	return r.simple(ctx, func() error { return r.Store.RemoveWorkspaceMember(ctx, app, ws, email, e) },
		one(KindWorkspaceMember, app, ws, strings.ToLower(email)))
}

// NarrowWorkspaceMember records an end brought forward.
func (r *recording) NarrowWorkspaceMember(ctx context.Context, app, ws, email string, until time.Time) error {
	return r.simple(ctx, func() error { return r.Store.NarrowWorkspaceMember(ctx, app, ws, email, until) },
		one(KindWorkspaceMember, app, ws, strings.ToLower(email), strconv.FormatInt(until.Unix(), 10)))
}

// PutWorkspaceMember records a change that brings an existing membership's
// end forward (or gives one that had none an end), as NarrowWorkspaceMember
// does; adding a member, or moving an end later, is not a removal.
func (r *recording) PutWorkspaceMember(ctx context.Context, m store.WorkspaceMember, e store.AdminEvent) error {
	return r.g.Revoke(ctx, func() ([]Removal, error) {
		if m.Until.IsZero() {
			return nil, nil
		}
		cur, err := r.Store.ListWorkspaceMembers(ctx)
		if err != nil {
			return nil, err
		}
		email := strings.ToLower(m.Email)
		for _, c := range cur {
			if c.App == m.App && c.Workspace == m.Workspace && c.Email == email && narrows(c.Until, m.Until) {
				return one(KindWorkspaceMember, m.App, m.Workspace, email, strconv.FormatInt(m.Until.Unix(), 10)), nil
			}
		}
		return nil, nil
	}, func() error { return r.Store.PutWorkspaceMember(ctx, m, e) })
}

// TakeWorkspaceRole records one role's removal in one workspace.
func (r *recording) TakeWorkspaceRole(ctx context.Context, app, ws, email, role string, e *store.AdminEvent) error {
	return r.simple(ctx, func() error { return r.Store.TakeWorkspaceRole(ctx, app, ws, email, role, e) },
		one(KindWorkspaceRole, app, ws, strings.ToLower(email), role))
}

// RemoveUnusedWorkspaceRoles records each workspace role the access review
// takes away, and voids the intents of those it found given again meanwhile
// and kept.
func (r *recording) RemoveUnusedWorkspaceRoles(ctx context.Context, take []store.WorkspaceRole, events []store.AdminEvent) ([]store.WorkspaceRole, error) {
	var removed []store.WorkspaceRole
	err := r.g.Revoke(ctx, func() ([]Removal, error) {
		var out []Removal
		for _, a := range take {
			out = append(out, Removal{Kind: KindWorkspaceRole, Args: []string{a.App, a.Workspace, strings.ToLower(a.Email), a.Role}})
		}
		return out, nil
	}, func() error {
		var err error
		if removed, err = r.Store.RemoveUnusedWorkspaceRoles(ctx, take, events); err != nil {
			return err
		}
		done := make([]bool, len(take))
		for i, a := range take {
			for _, x := range removed {
				if x.App == a.App && x.Workspace == a.Workspace && x.Email == a.Email && x.Role == a.Role && x.CreatedAt.Equal(a.CreatedAt) {
					done[i] = true
				}
			}
		}
		for _, d := range done {
			if !d {
				return &PartialError{Done: done}
			}
		}
		return nil
	})
	return removed, err
}
