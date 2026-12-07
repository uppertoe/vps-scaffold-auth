package restoreguard

// Every piece of prose for restore detection is kept here, once. The email
// and the admin log's wording were approved by the owner on 7 December 2026;
// the operator commands' output and the log lines stand as written.

// The email to the administrators after a restore. Each %s is filled by
// the server (restore.go): a time, or a count in words with its noun.
const (
	MsgEmailSubject = "Everyone has been signed out after a restore"
	// %s: when the gateway found the restore.
	MsgEmailFound  = "On %s, the gateway found that its database had been restored from a backup, and signed everyone out."
	MsgEmailVoided = "The gateway has also cancelled every sign-in code, authenticator setup code and passkey sign-in that was under way."
	// %s: "one open invitation" or "three open invitations".
	MsgEmailInvitations = "The gateway has withdrawn %s. If an invitation is still wanted, send it again from the Invitations page."
	// %s: the time the restored database's guard was last written.
	MsgEmailBackupAt = "The backup was taken shortly after %s."
	// %s: the time of the newest admin log entry in the restored database.
	MsgEmailBackupAfter = "The backup was taken after %s, the time of the newest entry in its admin log."
	// %s: "the one removal" or "the four removals".
	MsgEmailRepeated   = "The gateway has repeated %s made since the backup, from the record it keeps outside the backups."
	MsgEmailNoRemovals = "No passkey, card, authenticator, role or list membership was removed between the backup and the restore."
	MsgEmailNoRecord   = "The gateway has no record of the removals made since the backup. If you removed a passkey, card, authenticator, role or list membership since then, remove it again."
	// After a host rebuilt with its ledger put back from the platform's
	// copy, which may stop short of the moment the old host was lost. The
	// first %s: "the one removal", "the four removals" or "no removals"; the
	// second: the time of the ledger's newest record. Approved by the owner
	// on 7 December 2026.
	MsgEmailRepeatedUpTo = "The gateway has repeated %s recorded up to %s. If you removed a passkey, card, authenticator, role or list membership after then, remove it again."
	// %s: "one card" or "two cards".
	MsgEmailCardsLost = "The gateway has withdrawn %s that had been replaced since the backup, because the restore lost each new code. If a card is still needed, create a new one on the Cards page."
	// %s: "one authenticator" or "two authenticators".
	MsgEmailAuthenticators = "The gateway has removed %s again. If an administrator replaced their authenticator since the backup, they need to set it up again with a new setup code."
	// %s: "one removal" or "two removals".
	MsgEmailReplayFailed = "The gateway could not repeat %s. The gateway's log names each removal that needs to be made again by hand."
)

// The admin log: the actor of the restore's entry, and the action's label.
const (
	ActorRestoreDetected = "restore detected"
	MsgAuditLabel        = "Signed everyone out after a restore"
)

// The process log.
const (
	LogFound        = "restore: the database has been restored from a backup, so the gateway is signing everyone out"
	LogDone         = "restore: the gateway has signed everyone out and repeated the recorded removals"
	LogLive         = "restore: the database was replaced while the gateway was running, so the gateway is stopping, and its next start will sign everyone out"
	LogOff          = "restore: RESTORE_GUARD_DIR is not set, so the gateway can detect a restore only when the restore runs -after-restore"
	LogUnusable     = "restore: the gateway cannot use RESTORE_GUARD_DIR, so it can detect a restore only when the restore runs -after-restore"
	LogWrite        = "restore: the gateway could not write its guard, and will try again in a minute"
	LogCheck        = "restore: the gateway could not check for a restore"
	LogRecord       = "restore: the gateway could not record a removal outside the backups"
	LogReplayFailed = "restore: the gateway could not repeat a recorded removal"
	LogResealed     = "restore: the gateway has sealed its record of removals again under DATA_ENCRYPTION_KEY"
	LogSkipped      = "restore: the gateway skipped lines of its record of removals that it could not read"
)

// Why a database is taken to be restored, for the log and -check-revocations.
const (
	ReasonMarked     = "the restore ran -after-restore"
	ReasonGuardEmpty = "the database has a guard, and RESTORE_GUARD_DIR is empty"
	ReasonOlder      = "the database is older than the guard"
	ReasonLineage    = "the database belongs to another guard"
	ReasonBehind     = "the database's generation is behind the guard's"
)

// -after-restore and -check-revocations.
const (
	// %s: the database's path.
	MsgMarked = "The database at %s is marked as restored. The gateway signs everyone out at its next start, or within a minute if it is running."
	// %s: the directory.
	MsgCheckDir       = "The restore guard keeps its record in %s."
	MsgConfigNoDir    = "RESTORE_GUARD_DIR is not set, so the gateway can detect a restore of its database only when the restore runs -after-restore."
	MsgCheckNoDir     = "RESTORE_GUARD_DIR is not set, so only -after-restore marks a restore."
	MsgCheckBadDir    = "The restore guard cannot read RESTORE_GUARD_DIR: %v"
	MsgCheckNoDB      = "There is no database at %s."
	MsgCheckPending   = "The next start would treat the database as restored, because %s."
	MsgCheckClean     = "The next start would not treat the database as restored."
	MsgCheckLast      = "The gateway last handled a restore at %s."
	MsgCheckNever     = "The gateway has not handled a restore on this database."
	MsgCheckLedger    = "The record of removals holds %d entries, the newest from %s."
	MsgCheckEmpty     = "The record of removals is empty."
	MsgCheckSkipped   = "The record of removals has %d lines that cannot be read."
	MsgCheckReaches   = "The record of removals for this database reaches to %s."
	MsgCheckGap       = "The record of removals for this database has a line missing or unreadable after then."
	MsgCheckUnapplied = "%d recorded removals are not yet applied to the database."
	MsgCheckPasskeys  = "%d removed passkeys are still in the database."
	MsgCheckCards     = "%d withdrawn or replaced card codes are still active."
	MsgCheckHolds     = "Every recorded removal holds."
	MsgCheckFails     = "Not every recorded removal holds."
)

// Logs and -check-revocations lines for a record that could not be kept.
const (
	LogUnrecorded = "restore: the gateway made a removal that it could not record outside the backups; a restore of a backup from before it will report the record as partial"
	LogIncomplete = "restore: the gateway could not mark its record of removals as incomplete"
	// %s: when the record became incomplete.
	MsgCheckIncomplete = "The record of removals has lacked a removal since %s, so a restore of a backup from before then reports it as partial."
)
