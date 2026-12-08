// Package store persists the service's state in SQLite: sign-in codes, the
// signed-in sessions, passkeys, admin authenticator secrets, groups and their
// members, app role assignments, invitations, break-glass cards, card designs
// and the audit trail. The browser's session cookie carries only a random
// token; the session itself is a row here, found by the token's hash.
package store

import (
	"context"
	"time"
)

// Store is the persistence interface. Implementations must be safe for
// concurrent use.
type Store interface {
	// SaveCode stores (replacing any existing code for the email) the hash of a
	// freshly issued OTP code with its expiry, resetting the attempt counter.
	SaveCode(ctx context.Context, email, codeHash string, expiresAt time.Time) error

	// EnsureCode stores codeHash for email only if no code currently exists for
	// it (insert-if-absent), so a live code is never clobbered. Used to persist
	// an unguessable, never-emailed decoy for addresses that are not sent a code,
	// so the /verify-code step is indistinguishable for permitted vs
	// non-permitted addresses (closing an oracle for who may sign in).
	EnsureCode(ctx context.Context, email, codeHash string, expiresAt time.Time) error

	// HasRecentCode reports whether an unconsumed code exists for email whose
	// expiry is later than minExpiry. Callers pass minExpiry = now + OTPTTL -
	// cooldown, i.e. "issued within the cooldown window", to suppress re-minting a
	// still-fresh code. ConsumeCode deletes the code only on a correct guess or
	// expiry (never on wrong guesses), so any surviving row is still usable.
	HasRecentCode(ctx context.Context, email string, minExpiry time.Time) (bool, error)

	// ConsumeCode atomically checks candidateHash against the stored code for
	// email, enforcing expiry, a per-clientIP wrong-guess cap and a daily cap
	// on the address, and consumes the code on a successful match. Exhausting
	// the per-IP cap returns ConsumeTooManyAttempts for that clientIP only and
	// leaves the code intact for other clients, so a third party cannot burn a
	// code the legitimate holder still has.
	//
	// maxAttempts caps wrong guesses per (email, client IP); maxTotalAttempts caps
	// wrong guesses for the code as a whole, across every IP. Reaching the total
	// deletes the code: a guesser who rotates source addresses gets at most
	// maxTotalAttempts tries at any one code, and the real owner simply requests
	// another. The per-IP cap is what stops one stranger burning a victim's code
	// cheaply; the total is what stops a distributed guess.
	//
	// Both reset with every new code, so neither bounds a guesser who asks for
	// fresh codes from many networks. The daily cap does: every wrong code
	// for email on day (a calendar date the caller names) is counted, across
	// all codes and all sources, and once maxDailyWrong are counted the
	// address's codes are not compared again that day (ConsumeDailyCap). A
	// maxDailyWrong of zero or less counts without capping.
	//
	// Every wrong code is also counted for all addresses together, under
	// SiteWrongCodes. Once siteDailyWrong are counted on day, no code is
	// compared (ConsumeSitePaused); the caller passes zero or less for a
	// request it exempts (from a listed network or a known browser), which
	// is still counted. The address's cap is checked first. counts are the
	// day's counts after this call.
	ConsumeCode(ctx context.Context, email, clientIP, candidateHash string, maxAttempts, maxTotalAttempts int, day string, maxDailyWrong, siteDailyWrong int, now time.Time) (res ConsumeResult, counts CodeCounts, err error)

	// WrongCodesToday returns how many wrong codes have been counted for
	// email, or for SiteWrongCodes, on day (see ConsumeCode).
	WrongCodesToday(ctx context.Context, email, day string) (int, error)

	// HasLoginBefore reports whether email signed in successfully before
	// before, to the second, as auth_events records it.
	HasLoginBefore(ctx context.Context, email string, before time.Time) (bool, error)
	// MarkNewBrowserNotice records that email is sent the new-browser
	// notice on day, and reports false when it had been recorded already.
	MarkNewBrowserNotice(ctx context.Context, email, day string) (bool, error)
	// UnmarkNewBrowserNotice forgets the day's notice for email, after the
	// mail relay refused it.
	UnmarkNewBrowserNotice(ctx context.Context, email, day string) error

	// DeleteExpiredCodes removes code rows whose expiry has passed. Called
	// opportunistically so decoys for never-verified addresses cannot accumulate
	// without bound.
	DeleteExpiredCodes(ctx context.Context, now time.Time) error
	// DeleteGuestAccount removes, in one transaction, email's passkeys, its
	// live code and its memberships of the groups keep does not keep. Either
	// all of it is removed or none of it. keep must not use the store. The
	// wrong-code counters, the logs and the session cutoffs are left.
	DeleteGuestAccount(ctx context.Context, email string, keep func(group string) bool) (GuestDeletion, error)

	// GetTOTPSecret returns the stored TOTP secret for an admin email. The value
	// is opaque to the store (encrypted by the caller).
	GetTOTPSecret(ctx context.Context, email string) (secret string, ok bool, err error)

	// ReserveTOTPAttempt counts one TOTP verification attempt BEFORE the code is
	// checked and returns the attempt's ordinal within the rolling window, in a
	// single transaction. Reserving first means the cap bounds how many codes
	// are ever checked, however many submissions arrive at once; a check-then-
	// record sequence would let every concurrent submission pass the check
	// before any failure was recorded. A successful login clears the counter.
	ReserveTOTPAttempt(ctx context.Context, email string, window time.Duration, now time.Time) (int, error)
	// UseTOTPStep records the time step of an accepted authenticator code
	// for the stored secret, refusing a step at or below the last one
	// (SQLite.UseTOTPStep).
	UseTOTPStep(ctx context.Context, email, sealed string, step, ceiling int64) (ok, ahead bool, err error)
	// ClearTOTPFailures resets the counter after a success.
	ClearTOTPFailures(ctx context.Context, email string) error
	// DeleteTOTPSecret removes the TOTP secret for an admin email (no-op if
	// absent). Used for admin-mediated 2FA reset/removal.
	DeleteTOTPSecret(ctx context.Context, email string) error
	// ResealSecrets passes every sealed value the store holds (SealedColumns)
	// to reseal, writes back each value reseal changes, and records that the
	// re-seal is done, all in one transaction: every change is saved, or,
	// when reseal or a write fails, none is. Once the record exists it does
	// nothing and reports ran false.
	ResealSecrets(ctx context.Context, now time.Time, reseal func(column, value string) (string, bool, error)) (ran bool, err error)
	// SealedValues returns every non-empty sealed value (SealedColumns) in a
	// live row: an expired pending secret and a withdrawn card's code are
	// left out, since neither is opened again.
	SealedValues(ctx context.Context, now time.Time) ([]SealedValue, error)
	// RotateSealed passes every sealed value SealedValues would return to
	// reseal (unless nil) and writes back each value reseal changes, and
	// stores keyCheck as the key check unless it is empty, in one
	// transaction: every change is saved, or, when reseal or a write
	// fails, none is.
	RotateSealed(ctx context.Context, now time.Time, keyCheck string, reseal func(column, value string) (string, bool, error)) error
	// KeyCheck returns the stored key check (key_rotation.go in the
	// server); ok is false when there is none.
	KeyCheck(ctx context.Context) (sealed string, ok bool, err error)

	// --- Authenticator setup (totp_setup.go) ---

	// SaveTOTPSetupCode stores a setup code's hash for an address, replacing
	// any earlier code for it.
	SaveTOTPSetupCode(ctx context.Context, c TOTPSetupCode) error
	// GetTOTPSetupCode returns an address's setup code, expired or not.
	GetTOTPSetupCode(ctx context.Context, email string) (TOTPSetupCode, bool, error)
	// SaveTOTPPending stores a session's new secret, waiting for its first
	// code, replacing any earlier one for the session.
	SaveTOTPPending(ctx context.Context, p TOTPPending, now time.Time) error
	// GetTOTPPending returns a session's pending secret, expired or not.
	GetTOTPPending(ctx context.Context, sessionID int64) (TOTPPending, bool, error)
	// DeleteTOTPPending deletes a session's pending secret.
	DeleteTOTPPending(ctx context.Context, sessionID int64) error
	// TOTPSetupSpent reports whether the first-administrator code with this
	// hash has been spent.
	TOTPSetupSpent(ctx context.Context, codeHash string) (bool, error)
	// SpendTOTPSetupCode records a first-administrator code's hash as spent.
	SpendTOTPSetupCode(ctx context.Context, codeHash, email string, now time.Time) error
	// AnyTOTPSecret reports whether any of the addresses has a secret.
	AnyTOTPSecret(ctx context.Context, emails []string) (bool, error)
	// ConfirmTOTPPending saves a confirmed pending secret, atomically with
	// spending what allowed it (see SQLite.ConfirmTOTPPending).
	ConfirmTOTPPending(ctx context.Context, p TOTPPending, admins []string, now time.Time) error

	// --- DB-managed groups ---

	// ListGroups returns all groups, ordered by name.
	ListGroups(ctx context.Context) ([]Group, error)
	// CreateGroup inserts a group (no-op if it already exists).
	CreateGroup(ctx context.Context, name, label string) error
	// AddGroupInclude makes every member of included a member of group too;
	// ErrIncludeCycle refuses a self-include or a cycle, and ErrGroupKind
	// an include where either group is not a list.
	AddGroupInclude(ctx context.Context, group, included string) error
	RemoveGroupInclude(ctx context.Context, group, included string) error
	// ListGroupIncludes returns group -> included groups.
	ListGroupIncludes(ctx context.Context) (map[string][]string, error)
	// AddGroupMembers adds several addresses at once and returns those that
	// were not already members.
	AddGroupMembers(ctx context.Context, group string, emails []string) ([]string, error)
	// ApplyGroupSync adds and removes a feed-filled group's members in one
	// transaction; Set/ListGroupSyncState record each feed's last outcome.
	ApplyGroupSync(ctx context.Context, group string, add, remove []string, events []AdminEvent) error
	SetGroupSyncState(ctx context.Context, st GroupSyncState) error
	ListGroupSyncStates(ctx context.Context) (map[string]GroupSyncState, error)
	// UpdateGroupLabel changes an existing group's display label. It reports
	// whether the group exists.
	UpdateGroupLabel(ctx context.Context, name, label string) (bool, error)
	// SetGroupOrg sets a domain group's organisation name (empty for none).
	// It reports whether the domain group exists.
	SetGroupOrg(ctx context.Context, name, org string) (bool, error)
	// SetGroupAddressForm sets a domain group's expected address form
	// (empty for no check). It reports whether the domain group exists.
	SetGroupAddressForm(ctx context.Context, name, form string) (bool, error)
	// DeleteGroup removes a group and (via cascade) its memberships. A group
	// a role assignment names is refused with ErrGroupHoldsRoles.
	// DeleteGroup also deletes, in the same transaction, every approval for
	// an app to read the group's members (see MemberReaderApproval).
	DeleteGroup(ctx context.Context, name string) error
	// RemoveGroupMember removes an email from a group.
	RemoveGroupMember(ctx context.Context, group, email string) error
	// GroupMembershipsOf returns the groups that hold email as a member of
	// their own, without the groups that include them.
	GroupMembershipsOf(ctx context.Context, email string) ([]string, error)
	// ListGroupMembers returns the member emails of a group, ordered.
	ListGroupMembers(ctx context.Context, group string) ([]string, error)
	// GroupsForEmail returns the group names an email belongs to.
	GroupsForEmail(ctx context.Context, email string) ([]string, error)
	// FindGroupMembers returns the memberships whose address contains sub,
	// ignoring case, ordered by address then group, at most limit of them.
	// It is the admin search's read of the lists.
	FindGroupMembers(ctx context.Context, sub string, limit int) ([]GroupMember, error)
	// GroupMemberCounts returns each group's number of direct members; a
	// group with none is absent.
	GroupMemberCounts(ctx context.Context) (map[string]int, error)

	// --- App roles (see roles.go) ---

	// CreateGroupOfKind inserts a group of the given kind (GroupKindList or
	// GroupKindDomain), ignoring a duplicate name as CreateGroup does. It
	// refuses to change the kind of an existing group.
	CreateGroupOfKind(ctx context.Context, name, label, kind string) error
	// AddGroupDomain adds an email domain rule to a domain group. It refuses
	// a list group (ErrGroupKind), a malformed domain (ErrInvalidDomain) and a
	// public webmail domain (ErrWebmailDomain).
	AddGroupDomain(ctx context.Context, group, domain string) error
	RemoveGroupDomain(ctx context.Context, group, domain string) error
	// ListGroupDomains returns domain group -> its domains, sorted.
	ListGroupDomains(ctx context.Context) (map[string][]string, error)
	// ApplyRoleChanges removes take and adds give, and records events, in
	// one transaction. It is the one way to give or take a role to a domain
	// group, a list, a person, a network or guests (see RoleAssignment); each
	// give is checked against its kind, and giving the same assignment again
	// replaces its until, how and created_by.
	ApplyRoleChanges(ctx context.Context, give, take []RoleAssignment, events []AdminEvent) error
	// GroupRoleCount returns how many role assignments name a group.
	GroupRoleCount(ctx context.Context, group string) (int, error)
	// ListRoleAssignments returns the assignments of one app, or of every app
	// when app is empty, ordered by app, role, kind and ref.
	ListRoleAssignments(ctx context.Context, app string) ([]RoleAssignment, error)

	// --- Invitations (see invitations.go) ---

	// CreateInvitations inserts invitations and their admin-log records in
	// one transaction, returning their IDs.
	CreateInvitations(ctx context.Context, invs []Invitation, events []AdminEvent) ([]int64, error)
	// ListInvitations returns every invitation, newest sent first.
	ListInvitations(ctx context.Context) ([]Invitation, error)
	GetInvitation(ctx context.Context, id int64) (Invitation, bool, error)
	// InvitationByTokenHash finds the invitation a link names, in any state.
	InvitationByTokenHash(ctx context.Context, tokenHash string) (Invitation, bool, error)
	// ResendInvitation replaces the token and the expiry, so the old link
	// stops working; WithdrawInvitation withdraws. Both refuse an accepted or
	// withdrawn invitation with ErrInvitationClosed, and record e.
	ResendInvitation(ctx context.Context, id int64, tokenHash string, sentAt, expiresAt time.Time, e AdminEvent) error
	WithdrawInvitation(ctx context.Context, id int64, at time.Time, e AdminEvent) error
	// MarkInvitationUndelivered records a refused email, unless the
	// invitation has been resent since.
	MarkInvitationUndelivered(ctx context.Context, id int64, tokenHash string) error
	// MarkInvitationDelivered reopens an invitation whose email carrying
	// tokenHash the mailer has accepted.
	MarkInvitationDelivered(ctx context.Context, id int64, tokenHash string) error
	// AcceptInvitation marks an open invitation for email accepted and gives
	// the person its role, in one transaction with e.
	AcceptInvitation(ctx context.Context, id int64, email string, now time.Time, e AdminEvent) (Invitation, error)
	// MarkReminderSent records the reminder before an assignment's end, and
	// reports false when it had been recorded already.
	MarkReminderSent(ctx context.Context, app, role, ref string, until, at time.Time) (bool, error)

	// --- Break-the-glass codes ---

	// CreateBreakGlassCode inserts a code and returns its id. CreatedAt/UpdatedAt
	// are set by the store.
	CreateBreakGlassCode(ctx context.Context, c BreakGlassCode) (int64, error)
	// ListBreakGlassCodes returns all codes, newest first.
	ListBreakGlassCodes(ctx context.Context) ([]BreakGlassCode, error)
	// GetBreakGlassCode returns a code by id (including its ciphertext).
	GetBreakGlassCode(ctx context.Context, id int64) (BreakGlassCode, bool, error)
	// LookupBreakGlassByTokenHash finds a code by its token hash regardless of
	// status, so the caller can distinguish active / revoked / unknown.
	LookupBreakGlassByTokenHash(ctx context.Context, tokenHash string) (BreakGlassCode, bool, error)
	// RevokeBreakGlassCode marks a code revoked and clears its sealed code,
	// which nothing opens once the card is withdrawn.
	RevokeBreakGlassCode(ctx context.Context, id int64) error
	// RemintBreakGlassCode replaces an active code's token (ciphertext +
	// hash). A withdrawn or unknown code is refused (ErrCardNotActive), so a
	// replacement never brings a withdrawn card back.
	RemintBreakGlassCode(ctx context.Context, id int64, newTokenEnc, newTokenHash string) error
	// RecordBreakGlassEvent appends an audit event. CreatedAt is set by the store.
	RecordBreakGlassEvent(ctx context.Context, e BreakGlassEvent) error

	// ListBreakGlassEvents returns events for a code (0 = all codes), newest
	// first, paginated.
	ListBreakGlassEvents(ctx context.Context, codeID int64, limit, offset int) ([]BreakGlassEvent, error)

	// --- PDF branding (singleton) ---

	// GetBranding returns the stored branding row. ok=false means none saved yet
	// (caller falls back to defaults).
	GetBranding(ctx context.Context) (b Branding, ok bool, err error)
	// SetBrandingImage stores (or replaces) the site logo.
	SetBrandingImage(ctx context.Context, which BrandingImage, data []byte, mime string) error
	// ClearBrandingImage removes the site logo.
	ClearBrandingImage(ctx context.Context, which BrandingImage) error

	// --- App settings (singleton) ---

	// GetAppSettings returns the runtime settings row (Exists=false if unsaved).
	GetAppSettings(ctx context.Context) (AppSettings, error)
	// SaveAppSettings upserts the runtime settings.
	SaveAppSettings(ctx context.Context, breakglassSecs int, notifyEmails, webhookURL string) error

	// --- Login & access audit ---

	// RecordAdminEvent appends an administrative-action audit row. CreatedAt is
	// taken from the event.
	RecordAdminEvent(ctx context.Context, e AdminEvent) error
	// ListAdminEvents returns admin-action events, newest first, paginated.
	ListAdminEvents(ctx context.Context, limit, offset int) ([]AdminEvent, error)
	// RecordAuthEvent appends a login-flow audit row. CreatedAt is taken from the
	// supplied value (callers pass the server clock).
	RecordAuthEvent(ctx context.Context, e AuthEvent) error
	// HasRecentLogin reports whether email signed in successfully from
	// clientIP at or after since (an AuthEventLogin with AuthOutcomeOK).
	HasRecentLogin(ctx context.Context, email, clientIP string, since time.Time) (bool, error)
	// RecordAppAccess records one app access, deduplicated on
	// (email, host, kind, bucket): a repeat within the same hour is a no-op.
	RecordAppAccess(ctx context.Context, a AppAccess) error
	// SummariseAppAccess folds the hourly app-access rows matching f into one
	// row per person, site and kind, newest last visit first. dayOffset (in
	// seconds east of UTC) sets where a day starts when counting days.
	SummariseAppAccess(ctx context.Context, f AccessFilter, dayOffset int) ([]AccessSummary, error)
	// SummarisePeople folds the rows matching f into one row per person,
	// with their sites and kinds of session, newest last visit first.
	SummarisePeople(ctx context.Context, f AccessFilter, dayOffset int) ([]AccessSummary, error)
	// UseChallenge records a passkey challenge as used until until, and
	// reports false if it was already used and has not expired.
	UseChallenge(ctx context.Context, hash []byte, until, now time.Time) (bool, error)
	// PruneChallenges deletes expired challenge entries and returns how many
	// remain.
	PruneChallenges(ctx context.Context, now time.Time) (int, error)
	// EndSessionsBefore ends every session for key (an address, or
	// "card:<id>") that began at or before at.
	EndSessionsBefore(ctx context.Context, key string, at time.Time) error
	// ListSessionCutoffs returns every cutoff, Unix seconds by key.
	ListSessionCutoffs(ctx context.Context) (map[string]int64, error)
	// --- The access review (access_review.go) ---

	// RecordRoleUse records that email was admitted to app at at.
	RecordRoleUse(ctx context.Context, email, app string, at time.Time) error
	// ListRoleUse returns every person's last use of every app.
	ListRoleUse(ctx context.Context) (map[RoleUseKey]time.Time, error)
	// LastRoleUse returns when email last used app, or the zero time.
	LastRoleUse(ctx context.Context, email, app string) (time.Time, error)
	// MarkUnusedNotice records a notice before an unused grant's removal,
	// and reports false when it had been recorded already.
	MarkUnusedNotice(ctx context.Context, n UnusedNotice) (bool, error)
	// ListUnusedNotices returns every recorded notice.
	ListUnusedNotices(ctx context.Context) ([]UnusedNotice, error)
	// MarkAccessSummary records a week's summary, and reports false when it
	// had been recorded already.
	MarkAccessSummary(ctx context.Context, week string, at time.Time) (bool, error)
	// ListAdminEventsBy returns actor's admin events at or after since,
	// oldest first.
	ListAdminEventsBy(ctx context.Context, actor string, since time.Time) ([]AdminEvent, error)
	// RemoveUnusedGrants removes the person grants in take that are still
	// as they were read, each with its event, and returns those removed.
	RemoveUnusedGrants(ctx context.Context, take []RoleAssignment, events []AdminEvent) ([]RoleAssignment, error)
	// AccessSummarySent reports whether a week's summary has been recorded.
	AccessSummarySent(ctx context.Context, week string) (bool, error)
	// PruneAccessReview deletes the access review's records older than
	// before.
	PruneAccessReview(ctx context.Context, before time.Time) error

	// FirstRun returns when the release name first ran on this database,
	// recording now if it never has.
	FirstRun(ctx context.Context, name string, now time.Time) (time.Time, error)
	// ReplaceDeclaredApps records the apps the manifest declares at this
	// start and returns those the previous start recorded.
	ReplaceDeclaredApps(ctx context.Context, apps []string) (previous []string, err error)
	// GroupKind returns a group's kind (GroupKindList or GroupKindDomain);
	// exists is false for a group that does not exist.
	GroupKind(ctx context.Context, group string) (kind string, exists bool, err error)
	// GroupMembersResolved returns the addresses group admits, through its
	// includes too; exists is false for a group that does not exist.
	GroupMembersResolved(ctx context.Context, group string) (members []string, exists bool, err error)
	// RecordMemberRead notes that an app read a group's members.
	RecordMemberRead(ctx context.Context, app, group, source string, at time.Time) error
	// ListMemberReaderApprovals returns every approved (app, group) pair from
	// the member-readers file, ordered by app and group.
	ListMemberReaderApprovals(ctx context.Context) ([]MemberReaderApproval, error)
	// MemberReaderApproved reports whether an administrator has approved app
	// reading group's members.
	MemberReaderApproved(ctx context.Context, app, group string) (bool, error)
	// ApproveMemberReader records an administrator's approval of app reading
	// group's members. It reports false, and changes nothing, when the pair
	// is already approved or the group does not exist.
	ApproveMemberReader(ctx context.Context, app, group, by string, at time.Time) (bool, error)
	// WithdrawMemberReader removes an approval; it reports false when there
	// was none.
	WithdrawMemberReader(ctx context.Context, app, group string) (bool, error)
	// SummariseMemberReads returns which apps read which groups since since.
	SummariseMemberReads(ctx context.Context, since time.Time) ([]MemberReadSummary, error)
	// AppAccessHosts lists the sites with an app-access row since since.
	AppAccessHosts(ctx context.Context, since time.Time) ([]string, error)
	// ListAuthEventsFiltered returns login-flow events matching f (Host is
	// ignored), newest first, at most limit.
	ListAuthEventsFiltered(ctx context.Context, f AccessFilter, limit int) ([]AuthEvent, error)
	// PruneAuditBefore deletes auth_events and app_access rows older than cutoff,
	// enforcing the retention window.
	PruneAuditBefore(ctx context.Context, cutoff time.Time) error

	// CreatePasskey stores a verified passkey and returns its ID. A credential
	// ID already stored (for anyone) is refused.
	CreatePasskey(ctx context.Context, p Passkey) (int64, error)
	// PasskeyByCredentialID finds the passkey a sign-in names.
	PasskeyByCredentialID(ctx context.Context, credentialID []byte) (Passkey, bool, error)
	// GetPasskey returns one passkey by ID (the renewal check).
	GetPasskey(ctx context.Context, id int64) (Passkey, bool, error)
	// ListPasskeys returns a person's passkeys, newest first.
	ListPasskeys(ctx context.Context, email string) ([]Passkey, error)
	// TouchPasskey records a sign-in: the new counter and the time.
	TouchPasskey(ctx context.Context, id int64, signCount uint32, now time.Time) error
	// DeletePasskey removes one of email's passkeys; false if it was not
	// theirs or did not exist.
	DeletePasskey(ctx context.Context, email string, id int64) (bool, error)
	// DeletePasskeys removes all of email's passkeys and returns how many.
	DeletePasskeys(ctx context.Context, email string) (int, error)

	// Card designs, and each card's design, download and test.
	CardDesignStore

	// The signed-in sessions (sessions.go).
	SessionStore

	// The workspaces of the @tenant apps (workspaces.go).
	WorkspaceStore

	// Close releases underlying resources.
	Close() error
}
