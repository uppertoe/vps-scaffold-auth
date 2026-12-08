// Groups (lists): members, includes, feed sync state and resolved membership.

package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
)

// --- DB-managed groups ---

// Group names cross the store's boundary in one form,
// authz.CanonicalGroupName: a name given to the store is folded to it, a
// lookup matches a stored name that folds to it (COLLATE NOCASE, which makes
// the same fold), and every name read back is folded to it. Every name the
// gateway writes is canonical already; a row written in another case, by
// hand or by a release before this rule, is still found, and is reported in
// the canonical form, so the role data and a session's groups always name a
// list the same way.

// canonGroup is authz.CanonicalGroupName.
func canonGroup(name string) string { return authz.CanonicalGroupName(name) }

// storedGroupName returns the name under which the group name stands is
// stored, for a row that refers to it: an older row may be stored in another
// case. A group not yet stored is given the canonical name.
func storedGroupName(ctx context.Context, q querier, name string) (string, error) {
	name = canonGroup(name)
	var stored string
	err := q.QueryRowContext(ctx, `SELECT name FROM groups WHERE name = ? COLLATE NOCASE ORDER BY name = ? DESC LIMIT 1`, name, name).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return name, nil
	}
	return stored, err
}

// ListGroups returns all groups ordered by name.
func (s *SQLite) ListGroups(ctx context.Context) ([]Group, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, label, kind, COALESCE(org, ''), COALESCE(address_form, ''), created_at FROM groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Group
	for rows.Next() {
		var g Group
		var created int64
		if err := rows.Scan(&g.Name, &g.Label, &g.Kind, &g.Org, &g.AddressForm, &created); err != nil {
			return nil, err
		}
		g.Name = canonGroup(g.Name)
		g.CreatedAt = time.Unix(created, 0)
		out = append(out, g)
	}
	return out, rows.Err()
}

// CreateGroup inserts a group, ignoring a duplicate name.
func (s *SQLite) CreateGroup(ctx context.Context, name, label string) error {
	name, err := storedGroupName(ctx, s.db, name)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO groups (name, label, created_at) VALUES (?, ?, ?)
		 ON CONFLICT(name) DO UPDATE SET label = excluded.label`,
		name, label, time.Now().Unix())
	return err
}

// UpdateGroupLabel changes an existing group's display label.
func (s *SQLite) UpdateGroupLabel(ctx context.Context, name, label string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE groups SET label = ? WHERE name = ? COLLATE NOCASE`, label, canonGroup(name))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SetGroupOrg sets a domain group's organisation name; an empty name is
// stored as NULL. It reports whether the domain group exists.
func (s *SQLite) SetGroupOrg(ctx context.Context, name, org string) (bool, error) {
	var v any
	if org != "" {
		v = org
	}
	res, err := s.db.ExecContext(ctx, `UPDATE groups SET org = ? WHERE name = ? COLLATE NOCASE AND kind = ?`, v, canonGroup(name), GroupKindDomain)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SetGroupAddressForm sets a domain group's expected address form; an empty
// form, for no check, is stored as NULL. The caller checks the form against
// the known ones. It reports whether the domain group exists.
func (s *SQLite) SetGroupAddressForm(ctx context.Context, name, form string) (bool, error) {
	var v any
	if form != "" {
		v = form
	}
	res, err := s.db.ExecContext(ctx, `UPDATE groups SET address_form = ? WHERE name = ? COLLATE NOCASE AND kind = ?`, v, canonGroup(name), GroupKindDomain)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ErrIncludeCycle is returned when including a group would make a group
// include itself, directly or through others.
var ErrIncludeCycle = errors.New("group include would create a cycle")

// AddGroupInclude makes every member of included a member of group too.
// Both groups must exist. A self-include, or one that would close a cycle, is
// refused with ErrIncludeCycle.
func (s *SQLite) AddGroupInclude(ctx context.Context, group, included string) error {
	group, included = canonGroup(group), canonGroup(included)
	if group == included {
		return ErrIncludeCycle
	}
	// Only a list includes another list: a domain group holds domains, not
	// people, so it neither includes nor is included.
	for _, g := range []string{group, included} {
		kind, ok, err := s.groupKind(ctx, g)
		if err != nil {
			return err
		}
		if ok && kind != GroupKindList {
			return ErrGroupKind
		}
	}
	// Check and insert in one transaction, so two opposite includes posted at
	// once cannot both pass the check.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	// A cycle forms if group is already reachable downwards from included.
	var n int
	if err := tx.QueryRowContext(ctx,
		`WITH RECURSIVE d(name) AS (
		   SELECT included FROM group_includes WHERE group_name = ? COLLATE NOCASE
		   UNION
		   SELECT gi.included FROM group_includes gi JOIN d ON gi.group_name = d.name COLLATE NOCASE
		 )
		 SELECT COUNT(*) FROM d WHERE name = ? COLLATE NOCASE`, included, group).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrIncludeCycle
	}
	if group, err = storedGroupName(ctx, tx, group); err != nil {
		return err
	}
	if included, err = storedGroupName(ctx, tx, included); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO group_includes (group_name, included, created_at) VALUES (?, ?, ?)
		 ON CONFLICT(group_name, included) DO NOTHING`,
		group, included, time.Now().Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// RemoveGroupInclude stops group including included.
func (s *SQLite) RemoveGroupInclude(ctx context.Context, group, included string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM group_includes WHERE group_name = ? COLLATE NOCASE AND included = ? COLLATE NOCASE`, canonGroup(group), canonGroup(included))
	return err
}

// ListGroupIncludes returns every include as group -> included groups.
func (s *SQLite) ListGroupIncludes(ctx context.Context) (map[string][]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT group_name, included FROM group_includes ORDER BY group_name, included`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var g, inc string
		if err := rows.Scan(&g, &inc); err != nil {
			return nil, err
		}
		g = canonGroup(g)
		out[g] = append(out[g], canonGroup(inc))
	}
	return out, rows.Err()
}

// AddGroupMembers adds several addresses to a group in one transaction and
// returns the ones that were not already members.
func (s *SQLite) AddGroupMembers(ctx context.Context, group string, emails []string) ([]string, error) {
	if err := s.refuseDomainGroup(ctx, group); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if group, err = storedGroupName(ctx, tx, group); err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	var added []string
	for _, e := range emails {
		res, err := tx.ExecContext(ctx,
			`INSERT INTO group_members (group_name, email, created_at) VALUES (?, ?, ?)
			 ON CONFLICT(group_name, email) DO NOTHING`, group, e, now)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			added = append(added, e)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return added, nil
}

// ApplyGroupSync adds and removes members of a feed-filled group, and records
// the audit events, in one transaction: the change and its record succeed or
// fail together.
func (s *SQLite) ApplyGroupSync(ctx context.Context, group string, add, remove []string, events []AdminEvent) error {
	if err := s.refuseDomainGroup(ctx, group); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if group, err = storedGroupName(ctx, tx, group); err != nil {
		return err
	}
	now := time.Now().Unix()
	for _, e := range add {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO group_members (group_name, email, created_at) VALUES (?, ?, ?)
			 ON CONFLICT(group_name, email) DO NOTHING`, group, e, now); err != nil {
			return err
		}
	}
	for _, e := range remove {
		if _, err := tx.ExecContext(ctx, `DELETE FROM group_members WHERE group_name = ? AND email = ?`, group, e); err != nil {
			return err
		}
	}
	for _, e := range events {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO admin_events (actor, action, target, detail, client_ip, user_agent, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			e.Actor, e.Action, e.Target, e.Detail, e.ClientIP, e.UserAgent, e.CreatedAt.Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetGroupSyncState records the outcome of a feed sync.
func (s *SQLite) SetGroupSyncState(ctx context.Context, st GroupSyncState) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO group_sync_state (group_name, last_attempt, last_success, status, detail, pending_add, pending_remove,
		   pending_hash, pending_add_list, pending_remove_list, accepted_list, held_since, kept_hash, added_from)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(group_name) DO UPDATE SET
		   last_attempt = excluded.last_attempt,
		   last_success = CASE WHEN excluded.last_success > 0 THEN excluded.last_success ELSE group_sync_state.last_success END,
		   status = excluded.status, detail = excluded.detail,
		   pending_add = excluded.pending_add, pending_remove = excluded.pending_remove,
		   pending_hash = excluded.pending_hash, pending_add_list = excluded.pending_add_list,
		   pending_remove_list = excluded.pending_remove_list, accepted_list = excluded.accepted_list,
		   held_since = excluded.held_since, kept_hash = excluded.kept_hash, added_from = excluded.added_from`,
		st.Group, st.LastAttempt.Unix(), unixOrZero(st.LastSuccess), st.Status, st.Detail, len(st.PendingAddList), len(st.PendingRemoveList),
		st.PendingHash, strings.Join(st.PendingAddList, "\n"), strings.Join(st.PendingRemoveList, "\n"), strings.Join(st.AcceptedList, "\n"),
		unixOrZero(st.HeldSince), st.KeptHash, joinPairs(st.AddedFrom))
	return err
}

// ListGroupSyncStates returns the last sync outcome per group.
func (s *SQLite) ListGroupSyncStates(ctx context.Context) (map[string]GroupSyncState, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT group_name, last_attempt, last_success, status, detail, pending_add, pending_remove,
		        pending_hash, pending_add_list, pending_remove_list, accepted_list, held_since, kept_hash, added_from FROM group_sync_state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]GroupSyncState{}
	for rows.Next() {
		var st GroupSyncState
		var attempt, success, heldSince int64
		var nAdd, nRemove int
		var addList, removeList, acceptedList, addedFrom string
		if err := rows.Scan(&st.Group, &attempt, &success, &st.Status, &st.Detail, &nAdd, &nRemove,
			&st.PendingHash, &addList, &removeList, &acceptedList, &heldSince, &st.KeptHash, &addedFrom); err != nil {
			return nil, err
		}
		st.AddedFrom = splitPairs(addedFrom)
		st.PendingAddList, st.PendingRemoveList = splitLines(addList), splitLines(removeList)
		st.AcceptedList = splitLines(acceptedList)
		st.LastAttempt = time.Unix(attempt, 0)
		if success > 0 {
			st.LastSuccess = time.Unix(success, 0)
		}
		if heldSince > 0 {
			st.HeldSince = time.Unix(heldSince, 0)
		}
		out[st.Group] = st
	}
	return out, rows.Err()
}

// joinPairs stores a map as sorted "key<TAB>value" lines; splitPairs reads it.
func joinPairs(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+"\t"+m[k])
	}
	return strings.Join(lines, "\n")
}

func splitPairs(s string) map[string]string {
	if s == "" {
		return nil
	}
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(line, "\t"); ok {
			out[k] = v
		}
	}
	return out
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// DeleteGroup removes a group; memberships, includes and domain rules
// cascade. A group that a role assignment names is refused with
// ErrGroupHoldsRoles, checked in the same transaction as the delete.
func (s *SQLite) DeleteGroup(ctx context.Context, name string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	n, err := groupRoleCountIn(ctx, tx, name)
	if err != nil {
		return err
	}
	if n > 0 {
		return ErrGroupHoldsRoles
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM groups WHERE name = ? COLLATE NOCASE`, canonGroup(name)); err != nil {
		return err
	}
	// An approval to read a group's members is for this group, never for a
	// group created later under the same name.
	if _, err := tx.ExecContext(ctx, `DELETE FROM member_reader_approvals WHERE group_name = ? COLLATE NOCASE`, canonGroup(name)); err != nil {
		return err
	}
	return tx.Commit()
}

// RemoveGroupMember removes an email from a group.
func (s *SQLite) RemoveGroupMember(ctx context.Context, group, email string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM group_members WHERE group_name = ? COLLATE NOCASE AND email = ?`, canonGroup(group), email)
	return err
}

// GroupMembershipsOf returns the groups that hold email as a member of their
// own, ordered, without the groups that include them.
func (s *SQLite) GroupMembershipsOf(ctx context.Context, email string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT group_name FROM group_members WHERE email = ? ORDER BY group_name`, email)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out = append(out, canonGroup(g))
	}
	return canonSorted(out), rows.Err()
}

// ListGroupMembers returns a group's member emails, ordered.
func (s *SQLite) ListGroupMembers(ctx context.Context, group string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT email FROM group_members WHERE group_name = ? COLLATE NOCASE ORDER BY email`, canonGroup(group))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// FindGroupMembers returns the memberships whose address contains sub,
// ignoring case, at most limit of them.
func (s *SQLite) FindGroupMembers(ctx context.Context, sub string, limit int) ([]GroupMember, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT group_name, email FROM group_members WHERE email LIKE ? ESCAPE '\' ORDER BY email, group_name LIMIT ?`,
		likeContains(sub), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GroupMember
	for rows.Next() {
		var m GroupMember
		if err := rows.Scan(&m.Group, &m.Email); err != nil {
			return nil, err
		}
		m.Group = canonGroup(m.Group)
		out = append(out, m)
	}
	return out, rows.Err()
}

// GroupMemberCounts returns each group's number of direct members.
func (s *SQLite) GroupMemberCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT group_name, COUNT(*) FROM group_members GROUP BY group_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var g string
		var n int
		if err := rows.Scan(&g, &n); err != nil {
			return nil, err
		}
		out[canonGroup(g)] += n
	}
	return out, rows.Err()
}

// GroupsForEmail returns the group names an email belongs to.
func (s *SQLite) GroupsForEmail(ctx context.Context, email string) ([]string, error) {
	// Direct memberships, then every group that includes one of them, and so
	// on upwards. UNION (not UNION ALL) drops repeats, so the walk ends even
	// if a cycle ever slipped past AddGroupInclude's check.
	rows, err := s.db.QueryContext(ctx,
		`WITH RECURSIVE g(name) AS (
		   SELECT group_name FROM group_members WHERE email = ?
		   UNION
		   SELECT gi.group_name FROM group_includes gi JOIN g ON gi.included = g.name COLLATE NOCASE
		 )
		 SELECT name FROM g ORDER BY name`, email)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, canonGroup(name))
	}
	return canonSorted(out), rows.Err()
}

// GroupMembersResolved returns the addresses a group admits: its own members
// and, through includes, the members of every group it includes, and so on
// down. It is the inverse of GroupsForEmail: an address is listed here
// exactly when group is among GroupsForEmail(address). exists is false when
// the group does not exist.
func (s *SQLite) GroupMembersResolved(ctx context.Context, group string) (members []string, exists bool, err error) {
	var one int
	switch err := s.db.QueryRowContext(ctx, `SELECT 1 FROM groups WHERE name = ? COLLATE NOCASE LIMIT 1`, canonGroup(group)).Scan(&one); {
	case err == sql.ErrNoRows:
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	rows, err := s.db.QueryContext(ctx,
		`WITH RECURSIVE g(name) AS (
		   SELECT ?
		   UNION
		   SELECT gi.included FROM group_includes gi JOIN g ON gi.group_name = g.name COLLATE NOCASE
		 )
		 SELECT DISTINCT email FROM group_members WHERE group_name COLLATE NOCASE IN (SELECT name FROM g) ORDER BY email`, canonGroup(group))
	if err != nil {
		return nil, true, err
	}
	defer rows.Close()
	members = []string{}
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, true, err
		}
		members = append(members, e)
	}
	return members, true, rows.Err()
}

// DeleteGuestAccount removes email's passkeys, its live code and its
// memberships of the groups keep does not keep, in one transaction, so a
// failure part-way removes nothing. keep runs inside the transaction, which
// holds the store's one connection, so it must not use the store.
func (s *SQLite) DeleteGuestAccount(ctx context.Context, email string, keep func(group string) bool) (GuestDeletion, error) {
	var out GuestDeletion
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	creds, err := queryColumn[[]byte](ctx, tx, `SELECT credential_id FROM passkeys WHERE email = ? ORDER BY id`, email)
	if err != nil {
		return out, err
	}
	groups, err := queryColumn[string](ctx, tx, `SELECT group_name FROM group_members WHERE email = ? ORDER BY group_name`, email)
	if err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE email = ?`, email); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM codes WHERE email = ?`, email); err != nil {
		return out, err
	}
	var lists []string
	for _, g := range groups {
		if keep != nil && keep(canonGroup(g)) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM group_members WHERE group_name = ? AND email = ?`, g, email); err != nil {
			return out, err
		}
		lists = append(lists, canonGroup(g))
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	out.Passkeys, out.Lists = creds, lists
	return out, nil
}

// queryColumn reads one column of every row a query returns.
func queryColumn[T any](ctx context.Context, tx *sql.Tx, query string, args ...any) ([]T, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var v T
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// canonSorted sorts canonical names and drops repeats: two stored rows that
// differ only in case name one group.
func canonSorted(names []string) []string {
	sort.Strings(names)
	out := names[:0]
	for i, n := range names {
		if i == 0 || n != names[i-1] {
			out = append(out, n)
		}
	}
	return out
}
