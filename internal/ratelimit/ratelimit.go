// Package ratelimit provides a small in-memory token-bucket limiter, keyed by
// an arbitrary string (email or client IP). It is sufficient for a
// single-instance service; there is no shared state across replicas.
//
// Each limiter holds at most a fixed number of buckets (DefaultMaxKeys unless
// WithMaxKeys says otherwise), so a spray of new keys cannot grow its memory
// without bound. When a new key would exceed the bound, the limiter first
// drops buckets that have refilled (they behave exactly like absent ones),
// then forgets the least recently seen bucket that still has a token, and only
// if every bucket is spent does it refuse the new key. A spent bucket is never
// forgotten. A bucket that is forgotten with tokens missing leaves its deficit
// in a fixed table of slots, tagged with a hash of its key, from which the
// key's next bucket starts, so forgetting a bucket does not reset its key to
// full. A key reads only a slot that carries its own tag: were deficits shared
// between keys, each key would start from another's deficit and add its own,
// and a spray of one request per key would push every slot to the limit and
// refuse every new key for a whole window. When two keys meet in one slot, the
// larger deficit is kept.
package ratelimit

import (
	"hash/maphash"
	"log/slog"
	"sync"
	"time"
)

// DefaultMaxKeys is the number of buckets a limiter holds unless WithMaxKeys
// says otherwise. TestHeapPerBucket measures a bucket at about 150 bytes of
// heap keyed by an IPv6 client address, 200 by an address and a client IP,
// and 390 by the longest address the gateway accepts and a client IP. The
// gateway has eleven limiters a stranger can fill: three keyed by address
// (about 20 MB each at the bound, with the longest addresses) and eight by
// client IP (about 7.5 MB each), and each also keeps 1.5 MiB of deficit
// slots (DefaultSlots), so all of them full at once hold about 140 MB, under
// a third of a 512 MB server. Ordinary use is far below the
// bound: the busiest limiter, keyed by address and client IP, holds the pairs
// seen in its last 15 minutes, which for a hospital's staff is hundreds. A
// higher bound would make the refusal of new keys (makeRoom) dearer to force,
// at the cost of that memory.
const DefaultMaxKeys = 50_000

// DefaultSlots is the number of deficit slots a limiter keeps once it first
// forgets a bucket: 24 bytes each, so 1.5 MiB a limiter.
const DefaultSlots = 1 << 16

// maxScan bounds the spent buckets makeRoom looks at for one that has
// regained a token.
const maxScan = 8

// Outcome is what Try decided.
type Outcome int

const (
	// Allowed: a token was spent.
	Allowed Outcome = iota
	// OverLimit: the key has no token left.
	OverLimit
	// Full: the key is new, and every bucket the limiter can hold is spent.
	Full
)

// slot holds the deficit (tokens missing from a full bucket) of the last
// bucket forgotten under it, as it stood at the time at, measured from the
// limiter's epoch, and the hash of that bucket's key.
type slot struct {
	deficit float64
	at      time.Duration
	tag     uint64
}

// LogRefused is the warning logged, at most once per refuseLogInterval, when a
// limiter whose every bucket is spent refuses a new key.
const LogRefused = "rate limiter full: new keys refused"

type bucket struct {
	tokens   float64
	lastSeen time.Time
	key      string
	// The bucket's place in its limiter's live or spent list (Limiter.live or Limiter.spent).
	prev, next *bucket
	spent      bool
}

// list is an intrusive doubly linked list of buckets, least recently seen at
// the front.
type list struct{ front, back *bucket }

func (q *list) pushBack(b *bucket) {
	b.prev, b.next = q.back, nil
	if q.back != nil {
		q.back.next = b
	} else {
		q.front = b
	}
	q.back = b
}

func (q *list) remove(b *bucket) {
	if b.prev != nil {
		b.prev.next = b.next
	} else {
		q.front = b.next
	}
	if b.next != nil {
		b.next.prev = b.prev
	} else {
		q.back = b.prev
	}
	b.prev, b.next = nil, nil
}

// Limiter allows up to `count` events per `window` per key, refilling
// continuously.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	// live holds the buckets that had a token left when last seen, and spent
	// those that had none, each least recently seen first. A live bucket
	// keeps its token until it is next seen, so the front of live is the
	// oldest bucket that may be forgotten. A spent bucket gains a token
	// within window/count of being seen, so the front of spent, once that
	// long has passed, may be forgotten too.
	live, spent list
	count       float64
	rate        float64 // tokens per second
	window      time.Duration
	maxKeys     int
	name        string
	now         func() time.Time
	lastGC      time.Time
	// refused counts the new keys refused since the last warning, which was
	// logged at lastWarn.
	refused  int
	lastWarn time.Time
	// slots holds the deficits of forgotten buckets, indexed by a hash of
	// the key keyed with seed, a random value of this process, so a client
	// cannot choose keys that share a slot. It is made on the first
	// forgetting.
	slots []slot
	// epoch is when the slots were made. Slot times are durations since it,
	// taken with Sub, so they follow the monotonic clock as the buckets'
	// do: a step of the wall clock neither clears nor extends a deficit.
	epoch  time.Time
	nSlots int
	seed   maphash.Seed
}

// Option configures a Limiter.
type Option func(*Limiter)

// WithMaxKeys bounds the buckets the limiter holds (DefaultMaxKeys if unset).
func WithMaxKeys(n int) Option {
	return func(l *Limiter) {
		if n > 0 {
			l.maxKeys = n
		}
	}
}

// WithName names the limiter in its warnings.
func WithName(name string) Option {
	return func(l *Limiter) { l.name = name }
}

// New returns a Limiter permitting count events per window per key.
func New(count int, window time.Duration, opts ...Option) *Limiter {
	l := &Limiter{
		buckets: make(map[string]*bucket),
		count:   float64(count),
		rate:    float64(count) / window.Seconds(),
		window:  window,
		maxKeys: DefaultMaxKeys,
		nSlots:  DefaultSlots,
		seed:    maphash.MakeSeed(),
		now:     time.Now,
	}
	for _, o := range opts {
		o(l)
	}
	return l
}

// Allow consumes one token for key, returning false if the key is over its
// limit, or if the key is new and every bucket the limiter can hold is spent.
func (l *Limiter) Allow(key string) bool {
	return l.Try(key) == Allowed
}

// Try is Allow, saying why a key was refused: OverLimit if the key has no
// token left, Full if the key is new and every bucket is spent.
func (l *Limiter) Try(key string) Outcome {
	l.mu.Lock()
	b, warn := l.refill(key, true)
	if b == nil {
		l.mu.Unlock()
		warn()
		return Full
	}
	out := OverLimit
	if b.tokens >= 1 {
		b.tokens--
		out = Allowed
	}
	l.place(b)
	l.mu.Unlock()
	return out
}

// Refund returns one token to key, up to the limit: for a caller that charges
// every attempt up front, so that simultaneous attempts cannot all pass a
// check before any is charged, and gives the token back when the outcome
// should be free (a correct code). A key with no bucket is already full, so
// refunding it changes nothing.
func (l *Limiter) Refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, _ := l.refill(key, false)
	if b == nil {
		return
	}
	if b.tokens++; b.tokens > l.count {
		b.tokens = l.count
	}
	l.place(b)
}

// refill returns key's bucket, topped up for the time since it was last seen.
// A key with no bucket is given one if create is set, room permitting, full
// less any deficit its slot holds;
// otherwise refill returns nil, and, when a new key was refused, a function
// that logs the refusal (call it after releasing the lock). Called with the
// lock held.
func (l *Limiter) refill(key string, create bool) (*bucket, func()) {
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		if !create {
			return nil, nil
		}
		// The sweep runs before the new bucket is added, which is full and
		// would otherwise be swept before its first token is spent.
		l.gc(now)
		if len(l.buckets) >= l.maxKeys && !l.makeRoom(now) {
			return nil, l.noteRefused(now)
		}
		b = &bucket{tokens: l.count - l.deficit(key, now), lastSeen: now, key: key}
		l.buckets[key] = b
		l.live.pushBack(b)
		return b, nil
	}
	b.tokens += now.Sub(b.lastSeen).Seconds() * l.rate
	if b.tokens > l.count {
		b.tokens = l.count
	}
	b.lastSeen = now
	return b, nil
}

// place moves b to the back of the live or spent list, by whether it has a
// token left. Called with the lock held, after b's tokens have changed.
func (l *Limiter) place(b *bucket) {
	l.list(b).remove(b)
	b.spent = b.tokens < 1
	l.list(b).pushBack(b)
}

func (l *Limiter) list(b *bucket) *list {
	if b.spent {
		return &l.spent
	}
	return &l.live
}

func (l *Limiter) drop(b *bucket) {
	l.list(b).remove(b)
	delete(l.buckets, b.key)
}

// makeRoom frees one place for a new bucket, reporting whether it could. The
// caller has already swept refilled buckets (gc, at most once per
// gcInterval). The candidates are the front of live, which has a token, and
// the first of the oldest maxScan spent buckets to have regained one. makeRoom
// forgets a candidate that has refilled if there is one, else the less
// recently seen, recording its deficit in its slot. It never forgets a spent
// bucket, and its work is bounded apart from the rate-limited sweep. Called
// with the lock held.
func (l *Limiter) makeRoom(now time.Time) bool {
	var cand []*bucket
	if b := l.live.front; b != nil {
		cand = append(cand, b)
	}
	for b, i := l.spent.front, 0; b != nil && i < maxScan; b, i = b.next, i+1 {
		if l.tokensAt(b, now) >= 1 {
			cand = append(cand, b)
			break
		}
	}
	if len(cand) == 0 {
		return false
	}
	victim := cand[0]
	for _, b := range cand {
		if l.tokensAt(b, now) >= l.count {
			victim = b
			break
		}
		if b.lastSeen.Before(victim.lastSeen) {
			victim = b
		}
	}
	l.forget(victim, now)
	return true
}

// forget drops b, recording its deficit in its key's slot. A slot that holds
// the same key's deficit is overwritten, since b started from it; one that
// holds another key's keeps the larger deficit as both stand at now. Called
// with the lock held.
func (l *Limiter) forget(b *bucket, now time.Time) {
	if d := l.count - l.tokensAt(b, now); d > 0 {
		if l.slots == nil {
			l.slots = make([]slot, l.nSlots)
			l.epoch = now
		}
		h := maphash.String(l.seed, b.key)
		s := &l.slots[h%uint64(len(l.slots))]
		if s.tag == h || d > l.decayed(s, now) {
			*s = slot{deficit: d, at: now.Sub(l.epoch), tag: h}
		}
	}
	l.drop(b)
}

// deficit is the deficit key's slot holds for it at now: none if the slot
// holds another key's. Called with the lock held.
func (l *Limiter) deficit(key string, now time.Time) float64 {
	if l.slots == nil {
		return 0
	}
	h := maphash.String(l.seed, key)
	s := &l.slots[h%uint64(len(l.slots))]
	if s.tag != h {
		return 0
	}
	return l.decayed(s, now)
}

// decayed is s's deficit less what has refilled since it was recorded.
func (l *Limiter) decayed(s *slot, now time.Time) float64 {
	d := s.deficit - (now.Sub(l.epoch)-s.at).Seconds()*l.rate
	return min(max(d, 0), l.count)
}

// tokensAt is b's tokens at now, uncapped.
func (l *Limiter) tokensAt(b *bucket, now time.Time) float64 {
	return b.tokens + now.Sub(b.lastSeen).Seconds()*l.rate
}

// noteRefused counts a refused new key and returns a function that logs the
// count, or does nothing if a warning was logged within refuseLogInterval.
// Called with the lock held.
func (l *Limiter) noteRefused(now time.Time) func() {
	l.refused++
	if !l.lastWarn.IsZero() && now.Sub(l.lastWarn) < refuseLogInterval {
		return func() {}
	}
	l.lastWarn = now
	name, n, refused := l.name, len(l.buckets), l.refused
	l.refused = 0
	return func() {
		slog.Warn(LogRefused, "limiter", name, "buckets", n, "refused", refused)
	}
}

// gc drops buckets that have refilled completely: a full bucket behaves
// exactly like an absent one, so dropping it changes no decision. Each bucket
// is full again within window of its last token being spent, so under a spray
// of new keys the map holds only recent activity, up to the bound. gc runs
// while the lock is held, only once the map is large, and at most once per
// gcInterval, so a spray cannot make every insert pay for a full sweep.
func (l *Limiter) gc(now time.Time) {
	if len(l.buckets) < gcThreshold || now.Sub(l.lastGC) < gcInterval {
		return
	}
	l.lastGC = now
	for _, b := range l.buckets {
		if l.tokensAt(b, now) >= l.count {
			l.drop(b)
		}
	}
}

const (
	gcThreshold       = 1000
	gcInterval        = time.Second
	refuseLogInterval = time.Minute
)
