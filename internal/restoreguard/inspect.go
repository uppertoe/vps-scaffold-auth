package restoreguard

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// Report is what Inspect found: counts and times only, never an address, a
// credential or a token, so that a restore drill can read it.
type Report struct {
	Lines []string
	Holds bool
}

// Inspect is -check-revocations: it reads the guard directory and the
// database at dbPath, read-only, and reports whether the next start would
// take the database as restored, the ledger's state, and whether the
// removals it records hold in the database. It takes no lock and writes
// nothing. Run after the gateway has started on a restored database, it
// should report that every recorded removal holds.
//
// open is the gateway's at-rest keyring's Open, for the ledger's sealed
// lines.
func Inspect(dir, dbPath string, open func(string) (string, error)) (Report, error) {
	var r Report
	add := func(format string, args ...any) { r.Lines = append(r.Lines, fmt.Sprintf(format, args...)) }
	usable := dir != ""
	var st *State
	var entries, raw []Entry
	bad := 0
	if dir == "" {
		add(MsgCheckNoDir)
	} else {
		err := CheckDir(dir)
		if err == nil {
			if st, err = readState(dir); err == nil {
				if raw, bad, err = readLedger(dir); err == nil {
					var unopened int
					entries, unopened = openEntries(raw, open)
					bad += unopened
				}
			}
		}
		if err != nil {
			add(MsgCheckBadDir, err)
			usable = false
		} else {
			add(MsgCheckDir, dir)
		}
	}
	var creds [][]byte
	var cards []string
	for _, e := range entries {
		switch {
		case e.Kind == KindPasskey && len(e.Args) == 1:
			if id, err := base64.RawURLEncoding.DecodeString(e.Args[0]); err == nil {
				creds = append(creds, id)
			}
		case (e.Kind == KindCard || e.Kind == KindCardReplaced) && len(e.Args) == 1:
			cards = append(cards, e.Args[0])
		}
	}
	chk, err := store.CheckRevocations(dbPath, creds, cards)
	if errors.Is(err, fs.ErrNotExist) {
		add(MsgCheckNoDB, dbPath)
		return r, nil
	}
	if err != nil {
		return r, err
	}
	var row *store.RestoreGuardRow
	if chk.HasRow {
		row = &chk.Row
	}
	v := judge(row, st, usable, false)
	if v.Restored {
		add(MsgCheckPending, v.Reason)
	} else {
		add(MsgCheckClean)
	}
	if row != nil && !row.RestoredAt.IsZero() {
		add(MsgCheckLast, stamp(row.RestoredAt))
	} else {
		add(MsgCheckNever)
	}
	unapplied := 0
	gaps := false
	if len(entries) == 0 {
		add(MsgCheckEmpty)
	} else {
		removals := 0
		for _, e := range entries {
			if e.Kind != KindCheckpoint && e.Kind != KindVoid {
				removals++
			}
		}
		// The count is of removals; the time is of the newest line,
		// checkpoints included.
		add(MsgCheckLedger, removals, stamp(time.Unix(entries[len(entries)-1].At, 0)))
		// What a start would make again now, whether or not it would take
		// the database as restored.
		unapplied = len(selectEntries(entries, v))
		add(MsgCheckUnapplied, unapplied)
		if at, _, gap := reach(entries, raw, v.Lineage); v.Known && !at.IsZero() {
			add(MsgCheckReaches, stamp(at))
			if gap {
				add(MsgCheckGap)
				gaps = true
			}
		}
	}
	if bad > 0 {
		add(MsgCheckSkipped, bad)
	}
	// A removal made unrecorded, as the generation file or the database
	// marks it: it fails the check while the database is at or before it.
	var inc State
	if st != nil {
		inc = State{IncSince: st.IncSince, IncGen: st.IncGen}
	}
	if row != nil && !row.IncompleteSince.IsZero() {
		if since := row.IncompleteSince.Unix(); inc.IncSince == 0 || since < inc.IncSince {
			inc.IncSince = since
		}
		if row.IncompleteGen > inc.IncGen {
			inc.IncGen = row.IncompleteGen
		}
	}
	incomplete := false
	if inc.IncSince != 0 {
		add(MsgCheckIncomplete, stamp(time.Unix(inc.IncSince, 0)))
		incomplete = row == nil || row.Gen <= inc.IncGen
	}
	add(MsgCheckPasskeys, chk.PasskeysPresent)
	add(MsgCheckCards, chk.CardsActive)
	// A line the keys given cannot open, or a gap in the numbers, fails
	// the check as it makes the gateway's own start report a partial record.
	r.Holds = (dir == "" || usable) && !v.Restored && unapplied == 0 && bad == 0 && !gaps && !incomplete &&
		chk.PasskeysPresent == 0 && chk.CardsActive == 0
	if r.Holds {
		add(MsgCheckHolds)
	} else {
		add(MsgCheckFails)
	}
	return r, nil
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }
