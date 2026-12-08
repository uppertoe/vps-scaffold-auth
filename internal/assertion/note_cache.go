package assertion

import (
	"sync"
	"time"
)

// NoteReuse is the least lifetime a cached note must have left to be sent
// again. A note lasts Lifetime (60 seconds), so a note is signed at most once
// every 45 seconds for one set of claims, and a verifier's leeway (30
// seconds) covers the last 15.
const NoteReuse = 15 * time.Second

// NoteCacheSize is the most notes the cache holds, about 7 KB each, so about
// 7 MiB in all.
const NoteCacheSize = 1024

// NoteCache reuses an ML-DSA-87 note while it has at least NoteReuse left.
// ML-DSA-87 signing costs about twenty times Ed25519's, so signing every
// admission would multiply /verify's cost; a cached note costs a map lookup.
//
// The cache is keyed by the claims the headers repeat: the app (aud), the
// identity (sub, which is Remote-User and Remote-Email), the roles
// (Remote-Roles), the kind of reader and the tenant. The tenant is in the
// key because two sessions of one address in different workspaces would
// otherwise share a note, and one would be sent the other's workspace. A note is therefore sent again only
// with an answer whose headers are byte-identical to its claims. A change of
// roles changes the key, so the next admission signs afresh. A session that
// ends, a passkey or card withdrawn, or a person removed stops /verify from
// admitting, so the cached note is never reached, and it ages out within 60
// seconds. A new key needs a restart, which empties the cache.
//
// When the cache is full, expired notes are swept; if it is still full, the
// note is signed and not stored, so a flood of identities costs signatures,
// never memory.
//
// Concurrent misses for the same claims sign once: the first signs, and the
// others wait for its note (a single flight), so a burst of requests from
// one person, or from many network readers of one app, costs one signature.
type NoteCache struct {
	signer *MLDSASigner
	// mint signs a note; it is signer.Mint, and a test may count the calls.
	mint func(aud, sub, roles, reader, tenant string, now time.Time) (string, error)

	mu      sync.Mutex
	notes   map[noteKey]cachedNote
	flights map[noteKey]*flight
}

// flight is a signature under way for one key. done is closed when it ends;
// note is then the note, or empty if the signing panicked.
type flight struct {
	done chan struct{}
	note cachedNote
}

type noteKey struct{ aud, sub, roles, reader, tenant string }

type cachedNote struct {
	token string
	iat   int64
	exp   int64
}

// NewNoteCache returns an empty cache in front of signer.
func NewNoteCache(signer *MLDSASigner) *NoteCache {
	return &NoteCache{signer: signer, mint: signer.Mint, notes: map[noteKey]cachedNote{}, flights: map[noteKey]*flight{}}
}

// Signer is the signer behind the cache.
func (c *NoteCache) Signer() *MLDSASigner { return c.signer }

// Len is the number of notes held, expired or not.
func (c *NoteCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.notes)
}

// Mint returns a note for these claims: a cached one signed no later than
// now with at least NoteReuse left, or a new one. A tenant ValidTenant
// refuses is refused before the cache is read, so it is never cached.
func (c *NoteCache) Mint(aud, sub, roles, reader, tenant string, now time.Time) (string, error) {
	if err := checkTenant(tenant); err != nil {
		return "", err
	}
	k := noteKey{aud, sub, roles, reader, tenant}
	c.mu.Lock()
	if n, ok := c.notes[k]; ok && fresh(n, now) {
		c.mu.Unlock()
		return n.token, nil
	}
	if f, ok := c.flights[k]; ok {
		c.mu.Unlock()
		<-f.done
		if f.note.token != "" && fresh(f.note, now) {
			return f.note.token, nil
		}
		// The flight failed, or its note does not suit this clock: sign
		// this one alone, without storing it.
		return c.mint(aud, sub, roles, reader, tenant, now)
	}
	f := &flight{done: make(chan struct{})}
	c.flights[k] = f
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.flights, k)
		c.mu.Unlock()
		close(f.done)
	}()

	tok, err := c.mint(aud, sub, roles, reader, tenant, now)
	if err != nil {
		return "", err
	}
	iat := now.Unix()
	n := cachedNote{token: tok, iat: iat, exp: iat + int64(Lifetime/time.Second)}
	f.note = n
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, held := c.notes[k]; !held && len(c.notes) >= NoteCacheSize {
		for key, old := range c.notes {
			if !fresh(old, now) {
				delete(c.notes, key)
			}
		}
		if len(c.notes) >= NoteCacheSize {
			return tok, nil
		}
	}
	c.notes[k] = n
	return tok, nil
}

// fresh reports whether n may be sent at now: it was signed no later than
// now, so a clock set back never sends a note from the future, and it has
// at least NoteReuse left.
func fresh(n cachedNote, now time.Time) bool {
	return n.iat <= now.Unix() && time.Unix(n.exp, 0).Sub(now) >= NoteReuse
}
