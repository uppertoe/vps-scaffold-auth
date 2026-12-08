package restoreguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// The kinds of recorded removal, and their arguments (Entry.Args).
const (
	KindPasskey       = "passkey"       // credential ID, base64url
	KindCard          = "card"          // the withdrawn card's token hash
	KindCardReplaced  = "card-replaced" // the replaced card's old token hash
	KindAuthenticator = "authenticator" // address, the replaced secret's name (Guard.SetSecretID)
	KindMember        = "member"        // list, address
	KindSync          = "sync"          // list, addresses...
	KindGroup         = "group"         // name
	KindInclude       = "include"       // group, included group
	KindDomain        = "domain"        // group, domain
	KindRole          = "role"          // app, role, kind, holder
	KindRoleUntil     = "role-until"    // app, role, kind, holder, the new end (Unix seconds)
	KindReader        = "reader"        // app, group
	KindGuest         = "guest"         // address, the lists it was taken off
	// Workspaces of a @tenant app. A retirement is replayed as a retirement,
	// inserting the retired row when the restored database lacks it, so
	// that the ID is never used again. A membership's removal is replayed as
	// a removal, with the member's roles there; with a fourth argument, the
	// new end (Unix seconds), as that end brought forward. A role's removal
	// is replayed in its own workspace only.
	// A workspace's creation is recorded too, before it commits, though it
	// is not a removal: a restore from before it would otherwise forget the
	// ID, and an administrator could give it to other people, whom the app
	// would then show the first workspace's data. It is replayed by inserting
	// the workspace retired when the restored database lacks it.
	KindWorkspaceCreated = "workspace-created" // app, workspace
	KindWorkspace        = "workspace"         // app, workspace
	KindWorkspaceMember  = "workspace-member"  // app, workspace, address[, the new end]
	KindWorkspaceRole    = "workspace-role"    // app, workspace, address, role
	// KindCheckpoint marks how far the ledger reaches: written at each
	// start and every hour, it repeats nothing.
	KindCheckpoint = "checkpoint"
	// KindVoid voids the intent line whose number it names: the removal it
	// announced failed.
	KindVoid = "void"
)

// Entry is one recorded removal, or a checkpoint: a line of the ledger.
// With the gateway's keys set (SetKeyring), the line holds the lineage, the
// generation and the time in clear, and the kind and arguments only in
// Sealed, which repeats the three and is checked against them when it is
// opened; the ledger can then be copied off the server (the platform's log
// export) without revealing an address, a credential or a token, and a line
// written by anyone without the key is not accepted.
//
// Seq numbers a lineage's lines from 1 without a gap, in clear and inside
// the seal, so that a copy missing a line is known to stop short there.
type Entry struct {
	Lineage string   `json:"l"`
	Seq     int64    `json:"n"`
	Gen     int64    `json:"g"`
	At      int64    `json:"t"`
	Kind    string   `json:"k,omitempty"`
	Args    []string `json:"a,omitempty"`
	Sealed  string   `json:"s,omitempty"`
}

// sealedBody is what Entry.Sealed holds.
type sealedBody struct {
	Lineage string   `json:"l"`
	Seq     int64    `json:"n"`
	Gen     int64    `json:"g"`
	At      int64    `json:"t"`
	Kind    string   `json:"k"`
	Args    []string `json:"a,omitempty"`
}

// sealEntry seals e's kind and arguments with seal.
func sealEntry(e Entry, seal func(string) (string, error)) (Entry, error) {
	body, err := json.Marshal(sealedBody{Lineage: e.Lineage, Seq: e.Seq, Gen: e.Gen, At: e.At, Kind: e.Kind, Args: e.Args})
	if err != nil {
		return e, err
	}
	sealed, err := seal(string(body))
	if err != nil {
		return e, err
	}
	return Entry{Lineage: e.Lineage, Seq: e.Seq, Gen: e.Gen, At: e.At, Sealed: sealed}, nil
}

// openEntries opens each sealed entry with open, and counts as bad each that
// does not open, or whose clear fields differ from its sealed ones. With
// open set, an entry in clear is bad too: only the gateway writes the
// ledger, and it seals every line. With open nil (a test, a tool with no
// keys) clear entries are taken as they are and sealed ones are bad.
func openEntries(raw []Entry, open func(string) (string, error)) ([]Entry, int) {
	var out []Entry
	bad := 0
	for _, e := range raw {
		if e.Sealed == "" {
			if open != nil {
				bad++
				continue
			}
			out = append(out, e)
			continue
		}
		if open == nil {
			bad++
			continue
		}
		plain, err := open(e.Sealed)
		var b sealedBody
		if err != nil || json.Unmarshal([]byte(plain), &b) != nil || b.Kind == "" ||
			b.Lineage != e.Lineage || b.Seq != e.Seq || b.Gen != e.Gen || b.At != e.At {
			bad++
			continue
		}
		out = append(out, Entry{Lineage: b.Lineage, Seq: b.Seq, Gen: b.Gen, At: b.At, Kind: b.Kind, Args: b.Args})
	}
	return out, bad
}

// The files in the guard directory. The ledger has a directory of its own,
// so that the platform can copy it off the server without the generation
// file, which must never be restored.
const (
	stateFile  = "generation"
	ledgerDir  = "ledger"
	ledgerFile = "revocations.jsonl"
)

// ledgerPath is the ledger's file in the guard directory dir.
func ledgerPath(dir string) string { return filepath.Join(dir, ledgerDir, ledgerFile) }

// ledgerKeep is how long an entry is kept: longer than any backup is.
const ledgerKeep = 400 * 24 * time.Hour

// readLedger reads every entry, and counts the lines that do not parse (a
// crash part-way through an append leaves at most one). A missing file is
// an empty ledger.
func readLedger(dir string) ([]Entry, int, error) {
	data, err := os.ReadFile(ledgerPath(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var out []Entry
	bad := 0
	// Split by hand, so that a line of any length is read, and one that does
	// not parse is skipped and counted like any other.
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil || (e.Kind == "" && e.Sealed == "") {
			bad++
			continue
		}
		out = append(out, e)
	}
	return out, bad, nil
}

// appendLedger appends e and waits for it to reach the disk.
func appendLedger(dir string, e Entry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, ledgerDir), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(ledgerPath(dir), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// pruneLedger drops the entries older than ledgerKeep, and the lines that
// cannot be read, rewriting the file only when there is something to drop.
func pruneLedger(dir string, now time.Time) error {
	entries, bad, err := readLedger(dir)
	if err != nil {
		return err
	}
	cut := now.Add(-ledgerKeep).Unix()
	kept := entries[:0:0]
	for _, e := range entries {
		if e.At >= cut {
			kept = append(kept, e)
		}
	}
	if len(kept) == len(entries) && bad == 0 {
		return nil
	}
	var b bytes.Buffer
	for _, e := range kept {
		line, err := json.Marshal(e)
		if err != nil {
			return err
		}
		b.Write(append(line, '\n'))
	}
	return writeAtomic(filepath.Join(dir, ledgerDir), ledgerFile, b.Bytes())
}

// writeAtomic replaces dir/name with data: a crash leaves the old file or the
// new one, never a part.
func writeAtomic(dir, name string, data []byte) error {
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ReadLedger reads the ledger in the guard directory dir and opens its
// lines with open, the gateway's at-rest keyring's Open; it returns the
// entries and the number of lines it could not read or open.
func ReadLedger(dir string, open func(string) (string, error)) ([]Entry, int, error) {
	raw, bad, err := readLedger(dir)
	if err != nil {
		return nil, 0, err
	}
	out, unopened := openEntries(raw, open)
	return out, bad + unopened, nil
}

// resealLedger seals again, under the current key, every line that opens
// only with the previous one (openWhich reports whether the current key
// opened it), in one atomic replacement of the file, so that the ledger is
// all under the current key once a rotation retires the previous key. A line
// that opens with neither is kept as it is. It reports how many it sealed
// again.
func resealLedger(dir string, openWhich func(string) (string, bool, error), seal func(string) (string, error)) (int, error) {
	raw, _, err := readLedger(dir)
	if err != nil || len(raw) == 0 {
		return 0, err
	}
	data, err := os.ReadFile(ledgerPath(dir))
	if err != nil {
		return 0, err
	}
	n := 0
	var b bytes.Buffer
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e Entry
		if json.Unmarshal(line, &e) == nil && e.Sealed != "" {
			if plain, current, err := openWhich(e.Sealed); err == nil && !current {
				if sealed, err := seal(plain); err == nil {
					e.Sealed = sealed
					if line, err = json.Marshal(e); err != nil {
						return 0, err
					}
					n++
				}
			}
		}
		b.Write(append(line, '\n'))
	}
	if n == 0 {
		return 0, nil
	}
	return n, writeAtomic(filepath.Join(dir, ledgerDir), ledgerFile, b.Bytes())
}
